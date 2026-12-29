// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-realtime, which grants threads a real-time priority.

use super::declaration::messages;

messages! {
    /// A thread was granted realtime scheduling.
    REALTIME_GRANTED = {
        id: "realtime-granted",
        message_id: 0xbe2c_922b_af3e_4cea_9cf6_84af_238f_94d1,
        kind: Operational,
        category: Security,
        title: "A thread is granted realtime scheduling",
        explanation: "The grant set SCHED_RR at the priority ATOMOS_REALTIME_PRIORITY says on \
                      the thread ATOMOS_REALTIME_THREAD of process ATOMOS_REALTIME_PROCESS, \
                      which asked over RealtimeKit's interface as what ATOMOS_REALTIME_ASKER \
                      names -- `compositor`, the compositor of the session at a seat's \
                      screen, or `sound-server`, the sound server of the person there -- of \
                      user ATOMOS_REALTIME_USER. The thread runs ahead of every ordinary \
                      thread, its process's realtime time bounded, until it ends or the \
                      canary finds it starving the machine.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A caller that is neither the compositor nor the sound server asked.
    REALTIME_CALLER_NOT_ENTITLED = {
        id: "realtime-caller-not-entitled",
        message_id: 0x0abd_a9cd_0631_4c5b_a9c6_5a3f_daef_58ae,
        kind: Operational,
        category: Security,
        title: "Realtime scheduling refused to a program that may not ask",
        explanation: "Process ATOMOS_REALTIME_PROCESS of user ATOMOS_REALTIME_USER asked for \
                      realtime scheduling of its thread ATOMOS_REALTIME_THREAD, and is \
                      neither the compositor of a session -- the session's leader -- nor that \
                      person's sound server, the two the grant serves (decision 0253). It \
                      was refused, and its thread runs as any thread does. A program that \
                      asks RealtimeKit whenever it may, as WirePlumber does, is refused this \
                      way as a matter of course.",
        remedy: "Nothing, unless the program is one that should run realtime: then report \
                 it to atomos.",
        finding: None,
    };

    /// The compositor or the sound server of a session not at a seat's
    /// screen asked.
    REALTIME_CALLER_AWAY = {
        id: "realtime-caller-away",
        message_id: 0x1f7a_54fb_6a9b_43ac_a9b7_a2ce_f88a_93e6,
        kind: Operational,
        category: Security,
        title: "Realtime scheduling refused to a session not at a seat's screen",
        explanation: "The compositor of a session in the background of its seat, or the sound \
                      server of user ATOMOS_REALTIME_USER while that person is at no seat's \
                      screen -- logged in over SSH alone, say -- asked for realtime \
                      scheduling of thread ATOMOS_REALTIME_THREAD. Only the session a person \
                      sits at is served, so that nobody away from the screen takes the \
                      processors from the one who is; it was refused, and its thread runs as \
                      any thread does.",
        remedy: "Nothing: the session's sound and screen are served again once it is at the \
                 screen, as its programs ask again.",
        finding: None,
    };

    /// Any other call that is not granted.
    REALTIME_REFUSED = {
        id: "realtime-refused",
        message_id: 0x0acd_3fe2_28e5_4d04_88c2_a5b5_3b25_3729,
        kind: Operational,
        category: Security,
        title: "A call for realtime scheduling is refused",
        explanation: "A call of RealtimeKit's interface was refused for the reason the entry \
                      gives: a priority, thread or process outside what the caller may ask, a \
                      process whose realtime time is not bounded, a caller that holds as \
                      many realtime threads as it may, a raised nice level, which is never \
                      granted, a call whose arguments do not read, a caller the bus could not \
                      tell, or the grants refused for a while after starvation or while \
                      nothing guards against it. ATOMOS_REALTIME_USER and \
                      ATOMOS_REALTIME_THREAD name the caller's user and the thread, where \
                      they are known.",
        remedy: "Nothing, unless a program that should run realtime keeps being refused: \
                 then the reason says what it asks wrongly.",
        finding: None,
    };

    /// A user, or callers the bus could not tell, asked more than the
    /// grant takes within its window.
    REALTIME_CALLS_LIMITED = {
        id: "realtime-calls-limited",
        message_id: 0xf338_f64f_b28f_4b11_8290_ad91_3191_4ed0,
        kind: Operational,
        category: Security,
        title: "Calls for realtime scheduling refused for their number",
        explanation: "User ATOMOS_REALTIME_USER -- or, without the field, callers the bus \
                      could not tell -- asked for realtime scheduling more often within the \
                      window than the grant answers, which the entry counts. Every further \
                      call is refused until the window ends, and not said again until then, \
                      so that nobody floods the grant or the journal.",
        remedy: "Nothing, unless it recurs: then see which of the user's programs asks in a \
                 loop.",
        finding: None,
    };

    /// The canary or its watchdog could not be scheduled as they must be:
    /// nothing is granted.
    REALTIME_UNGUARDED = {
        id: "realtime-unguarded",
        message_id: 0x61e6_5a68_9272_4851_bd2e_1400_d573_4db4,
        kind: Operational,
        category: Reliability,
        title: "No realtime scheduling is granted: nothing guards against starvation",
        explanation: "The grant guards the machine against realtime threads that keep the \
                      processors from ordinary ones by a canary at nice -20 and a watchdog \
                      at SCHED_FIFO above every grant, and the kernel refused to schedule \
                      one of them so, for the reason the entry gives. Without them no \
                      thread is granted: sound and the screen run as ordinary threads, and \
                      may stutter under load.",
        remedy: "See whether the unit of atomos-realtime still holds CAP_SYS_NICE and may \
                 set realtime scheduling (RestrictRealtime=no), and mend it.",
        finding: None,
    };

    /// The canary starved: every thread granted was demoted.
    REALTIME_STARVATION = {
        id: "realtime-starvation",
        message_id: 0xdba2_d960_8808_44f6_b21e_3ad3_6fa9_2d03,
        kind: Operational,
        category: Reliability,
        title: "Realtime threads starved the machine, and were demoted",
        explanation: "The grant's canary, an ordinary thread at nice -20, went unheard for \
                      ATOMOS_REALTIME_UNHEARD_MS milliseconds: threads granted realtime \
                      scheduling kept the processors from every ordinary one. Each thread \
                      granted -- each ATOMOS_REALTIME_THREAD of the entry -- was set back to \
                      SCHED_OTHER at once, and realtime scheduling is refused for as long as \
                      the entry says.",
        remedy: "See which program held the threads the entry names -- a sound server or a \
                 compositor caught in a loop -- and report it; the grants resume by \
                 themselves.",
        finding: None,
    };

    /// A thread granted could not be demoted.
    REALTIME_NOT_DEMOTED = {
        id: "realtime-not-demoted",
        message_id: 0xbc28_5b72_2529_49db_84a8_1b9f_c5c9_071c,
        kind: Operational,
        category: Reliability,
        title: "A thread granted realtime scheduling could not be demoted",
        explanation: "The canary starved, and the grant set every thread it granted back to \
                      SCHED_OTHER; the kernel refused it for thread ATOMOS_REALTIME_THREAD of \
                      user ATOMOS_REALTIME_USER, for the reason the entry gives. The thread \
                      may still hold realtime scheduling, bounded by its process's realtime \
                      time.",
        remedy: "Stop the program that holds the thread; if the kernel keeps refusing, \
                 report it to atomos.",
        finding: None,
    };

    /// The grant could not serve: the bus failed, the name is another's,
    /// or a thread of its own could not start.
    REALTIME_SERVICE_FAILED = {
        id: "realtime-service-failed",
        message_id: 0x4af6_53e8_d09f_4d33_b0c9_3487_245e_4f61,
        kind: Operational,
        category: Reliability,
        title: "The grant of realtime scheduling failed",
        explanation: "atomos-realtime could not serve RealtimeKit's name, and ended: the \
                      system bus failed, another process owns the name, or a thread of its \
                      own could not be started, as the entry says. The bus starts it again \
                      on the next call; until then nothing is granted.",
        remedy: "Where another process owns org.freedesktop.RealtimeKit1, remove it: atomos's \
                 grant is the one that may. Otherwise see the system bus's own entries.",
        finding: None,
    };
}

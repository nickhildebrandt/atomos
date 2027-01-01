// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-settingsd, the settings daemon of a person's
//! session on the atomos Desktop (decisions 0215 and 0226): its start and
//! end, what logind, systemd, the compositor and the power service told it
//! or did not, what its policy of the person's absence did, the panel's
//! backlight, the sound server it speaks to for the quick settings, and
//! Bluetooth, which it hosts for Settings and the shell -- what the
//! Bluetooth service it hosts notes among them.

use super::declaration::messages;

messages! {
    /// The daemon could not start, and ended.
    SETTINGSD_NOT_STARTED = {
        id: "settingsd-not-started",
        message_id: 0x2fd6_505c_18c6_4d34_920a_0e64_62c7_0d90,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon could not start",
        explanation: "atomos-settingsd is a user service started with the \
                      person's graphical session: it dims, locks, blanks and \
                      suspends after their absence, sets the panel's \
                      brightness, warns of a low battery, locks the session \
                      as the lid closes, and serves Bluetooth to Settings. It \
                      ended as it started, for the reason the entry says: the \
                      system or the session bus could not be reached or \
                      failed, logind names no graphical session of the \
                      person, nothing names the session bus, another process \
                      holds the daemon's name on it, WAYLAND_SOCKET names no \
                      socket the compositor handed it, or the compositor's \
                      connection failed. Until it runs, none of that happens \
                      in the session.",
        remedy: "The session's manager starts it again with the session. \
                 Where another process holds its name, end that one. Where \
                 it was started by hand, start it in the person's graphical \
                 session instead. Otherwise read the entries of logind, of \
                 the session bus or of the compositor just before this one.",
        finding: None,
    };

    /// The daemon failed while it served, and ended.
    SETTINGSD_ENDED = {
        id: "settingsd-ended",
        message_id: 0x296d_adef_26a3_43c4_896b_ff6f_0ba2_65b9,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon failed and ended",
        explanation: "The settings daemon serves the session's power and \
                      Bluetooth while the session lasts, and needs the \
                      system bus, the session bus and the compositor's \
                      connection for it. One of them failed, or the kernel \
                      failed a wait or a timer -- the entry says which, with \
                      the cause -- and the daemon ended with a failure: until \
                      it runs again, nothing dims, locks or suspends the \
                      session for the person's absence.",
        remedy: "Nothing, where the session was ending. Otherwise systemd \
                 starts it again with the session; where it keeps ending, \
                 read the entries of the bus or the compositor the entry \
                 names.",
        finding: None,
    };

    /// The daemon serves the session.
    SETTINGSD_SERVING = {
        id: "settingsd-serving",
        message_id: 0x9975_ebd5_4705_4ac9_90a4_b28a_5cae_3c82,
        kind: Information,
        category: Build,
        title: "The settings daemon serves the session",
        explanation: "The settings daemon started: it serves its object on \
                      the session bus for the person's graphical session \
                      logind named, and acts on the person's absence. The \
                      entry names the bus name, the session and how long an \
                      absence lasts before the panel is dimmed, the session \
                      locked, the panel blanked, the coming suspend warned of \
                      and the machine suspended -- `never` for a phase that \
                      does not come, as an inhibitor or a virtual machine \
                      asks.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The person's absence reached a phase the compositor counted.
    SETTINGSD_IDLE_PHASE_REACHED = {
        id: "settingsd-idle-phase-reached",
        message_id: 0x99a9_1052_c58d_4110_8f7d_76c0_aef3_aa7b,
        kind: Information,
        category: Build,
        title: "The person's absence reached a phase",
        explanation: "The compositor counts how long the person has not \
                      used the machine and tells the settings daemon as each \
                      phase is reached; the daemon acts on it: it dims the \
                      panel, locks the session, blanks the panel, warns of \
                      the coming suspend or suspends the machine. The entry \
                      names the phase.",
        remedy: "Nothing.",
        finding: None,
    };

    /// logind's state is read again whole: a signal of its may have been
    /// lost.
    SETTINGSD_LOGIND_READ_AGAIN = {
        id: "settingsd-logind-read-again",
        message_id: 0xc79b_7b80_8ea4_4c47_a2d3_c949_49de_aee1,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon read logind's state again",
        explanation: "The settings daemon follows logind's signals of the \
                      session, its inhibitors, the lid and the machine's \
                      sleep. One may have been lost -- messages on the \
                      system bus were let go while a call waited, past what \
                      the daemon keeps, or logind came back after it had \
                      gone; the entry says which -- so the daemon read \
                      logind's state again whole and started the count of \
                      the person's absence again, as after a wake. A lid \
                      found closed locks the session.",
        remedy: "Nothing, where it is rare. Where it repeats, see which \
                 program floods the system bus, or why logind restarts.",
        finding: None,
    };

    /// logind's name on the system bus moved to another holder, or to
    /// none.
    SETTINGSD_LOGIND_MOVED = {
        id: "settingsd-logind-moved",
        message_id: 0xd508_7c8f_328e_496e_b812_9421_2115_d9b7,
        kind: Operational,
        category: Reliability,
        title: "logind's name moved on the system bus",
        explanation: "The settings daemon hears logind's signals only from \
                      the connection that holds logind's name on the system \
                      bus. That name moved -- logind ended or started again \
                      -- and the entry names its holder now, or nobody. While \
                      nobody holds it, nothing of logind's is heard; once it \
                      is held again, the daemon reads logind's state again \
                      whole.",
        remedy: "Nothing, where logind was restarted on purpose. Where it is \
                 held by nobody for long, see why systemd-logind is not \
                 running.",
        finding: None,
    };

    /// logind's inhibitors hold back other phases of an absence than
    /// before.
    SETTINGSD_INHIBITORS_CHANGED = {
        id: "settingsd-inhibitors-changed",
        message_id: 0xa894_9b34_c295_443f_9cbf_42e9_5491_eae9,
        kind: Information,
        category: Build,
        title: "Inhibitors hold back the session's idleness or sleep",
        explanation: "A program may hold back the session's idleness -- the \
                      dim, the lock, the blank -- or the machine's sleep by an \
                      inhibitor of logind's: a player while it plays, an \
                      installer while it works. The inhibitors changed, and \
                      the entry says whether idleness (by one of the person's \
                      own programs) and sleep (by anyone's) are held back \
                      now; the phases they hold back do not come.",
        remedy: "Nothing. `systemd-inhibit --list` names the programs that \
                 hold them.",
        finding: None,
    };

    /// The lid closed or opened.
    SETTINGSD_LID_MOVED = {
        id: "settingsd-lid-moved",
        message_id: 0xfbbe_76b3_565e_4a93_8c03_d12d_6154_5a52,
        kind: Information,
        category: Build,
        title: "The lid closed or opened",
        explanation: "logind told the settings daemon that the machine's lid \
                      closed or opened; the entry says which. A lid closed \
                      while the machine is not docked -- no external display \
                      in use -- locks the session.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The compositor said whether the session is locked.
    SETTINGSD_LOCK_HEARD = {
        id: "settingsd-lock-heard",
        message_id: 0xe50a_6fb9_025f_4bb8_acba_89ed_12fe_5520,
        kind: Information,
        category: Build,
        title: "The compositor said whether the session is locked",
        explanation: "The settings daemon takes whether the session is \
                      locked from the compositor alone -- its interface \
                      de.ts13.atomos.Compositor.Lock, its holder judged as \
                      the leader of the person's desktop session -- and \
                      never from logind's LockedHint, which the session's \
                      owner may set. It heard the compositor at the start or \
                      as the compositor's name changed hands; the entry says \
                      the lock and the compositor's connection.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Whether the session is locked is not known.
    SETTINGSD_LOCK_UNKNOWN = {
        id: "settingsd-lock-unknown",
        message_id: 0xb4bd_5ed9_4bcd_4b3c_99f3_32d4_4843_75f7,
        kind: Operational,
        category: Security,
        title: "Whether the session is locked is not known",
        explanation: "Nobody holds the compositor's name on the session's \
                      bus, or its holder is not the leader of the person's \
                      desktop session, or it did not answer, or messages on \
                      the session's bus were let go while a call waited -- \
                      its word of the lock may have been among them, and the \
                      compositor is asked again: the settings daemon does \
                      not know whether the session is locked. Bluetooth is \
                      held as locked until it knows -- nothing \
                      pairs --, and the idle lock and the lid lock run as \
                      for an unlocked session. The entry says why.",
        remedy: "Where the compositor ended, the session ends with it. A \
                 holder refused is a program of the person's that took the \
                 compositor's name: `busctl --user status \
                 de.ts13.atomos.Compositor` names it.",
        finding: None,
    };

    /// The machine woke from sleep, and the count of the absence starts
    /// again.
    SETTINGSD_MACHINE_WOKE = {
        id: "settingsd-machine-woke",
        message_id: 0x6e63_a9af_793f_4f8b_a9f2_3aa2_6048_0f9e,
        kind: Information,
        category: Build,
        title: "The machine woke, and the absence is counted again",
        explanation: "logind told the settings daemon that the machine woke \
                      from sleep. The count of the person's absence starts \
                      again -- a wake without input, an alarm's or the \
                      network's, is an absence too -- and the panel's level \
                      is read again, as the firmware may have set it anew.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A state the power service sent could not be read, and was passed
    /// over.
    SETTINGSD_POWER_STATE_PASSED_OVER = {
        id: "settingsd-power-state-passed-over",
        message_id: 0x64d2_6d9a_6150_44c2_989c_1cdb_7621_47e2,
        kind: Operational,
        category: Reliability,
        title: "A state of the power service was passed over",
        explanation: "The settings daemon follows the power service's state \
                      -- mains or battery, the battery's charge, the power \
                      profile -- to warn of a low battery and set its policy. \
                      One state it sent could not be read, for the reason \
                      the entry says, and was passed over: the daemon keeps \
                      the state it had until the next.",
        remedy: "The power service and the settings daemon come with one \
                 image, so this is a defect of atomos: report the entry.",
        finding: None,
    };

    /// The power service's subscription ended, and was made again at once:
    /// the battery is kept as it last said.
    SETTINGSD_POWER_SUBSCRIBED_AGAIN = {
        id: "settingsd-power-subscribed-again",
        message_id: 0xa3a6_b6bf_832a_473b_adb1_5678_9071_14e2,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon subscribed to the power service again",
        explanation: "The settings daemon's subscription to the power \
                      service's state ended -- the service ended the \
                      connection or the subscription, answered an error, or \
                      the connection failed; the entry says which. Where the \
                      subscription had brought a state, the service was \
                      stopped or restarted: the daemon subscribed again at \
                      once, and keeps the battery as it last said until the \
                      service says its state. Where it ended before it \
                      brought one, the daemon subscribed once more; a second \
                      such end in a row is a service that cannot serve \
                      (settingsd-power-service-lost).",
        remedy: "Nothing, where the power service was restarted. Where the \
                 entries go on, read atomos-power's own entries.",
        finding: None,
    };

    /// The power service went away before it said its state: the battery
    /// is not known, and the service is asked no more.
    SETTINGSD_POWER_SERVICE_LOST = {
        id: "settingsd-power-service-lost",
        message_id: 0x4505_e2e1_bf67_4439_82aa_88e8_d045_552c,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon lost the power service",
        explanation: "The settings daemon's subscription to the power \
                      service's state ended before it brought a state, a \
                      second time in a row, or with an error answered or a \
                      message garbled: the entry says why. The service \
                      cannot serve, and is asked no more -- a failing \
                      service is bounded by its unit's restarts, not by the \
                      daemon's calls. The battery is not known: no low \
                      battery is warned of, a warning shown is withdrawn, \
                      and the policy is that of a machine on mains, until \
                      the daemon starts again.",
        remedy: "Read atomos-power's own entries, and see whether \
                 atomos-power.service runs; then restart the settings \
                 daemon's unit, or log in again.",
        finding: None,
    };

    /// The power service's socket is not there: the battery is not known,
    /// and the service is asked no more.
    SETTINGSD_POWER_SERVICE_ABSENT = {
        id: "settingsd-power-service-absent",
        message_id: 0xb36a_ed07_38e3_4c2c_8b5e_fb36_9883_8a4c,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon found no power service",
        explanation: "The settings daemon could not connect to the power \
                      service's socket, for the cause the entry names. The \
                      socket is systemd's, and a connection made \
                      while the service does not run waits for systemd to \
                      start it: a socket that is not there finds no service \
                      to come, so the daemon asks no more. The battery is \
                      not known: no low battery is warned of, and the policy \
                      is that of a machine on mains, until the daemon starts \
                      again.",
        remedy: "Nothing, where the machine has no power service. Otherwise \
                 see whether atomos-power.socket is listening, and read its \
                 entries; then restart the settings daemon's unit, or log \
                 in again.",
        finding: None,
    };

    /// The daemon asks logind to lock the session.
    SETTINGSD_SESSION_LOCKING = {
        id: "settingsd-session-locking",
        message_id: 0xd4e8_f835_d222_4b2d_a5d7_a272_3489_3c9f,
        kind: Operational,
        category: Security,
        title: "The settings daemon locks the session",
        explanation: "The person's absence reached its lock, the lid closed \
                      while the machine was not docked, or logind's state \
                      could not be read: the settings daemon asks logind to \
                      lock the session, and the session's lock screen \
                      covers it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The daemon asks logind to suspend the machine: nobody used it.
    SETTINGSD_MACHINE_SUSPENDING = {
        id: "settingsd-machine-suspending",
        message_id: 0xd303_7746_4045_4212_91a5_968b_4200_46c2,
        kind: Information,
        category: Build,
        title: "The settings daemon suspends the machine",
        explanation: "Nobody used the machine for as long as its policy of \
                      an absence allows, and no inhibitor holds back its \
                      sleep: the settings daemon asks logind to suspend it.",
        remedy: "Nothing. Where the machine is not to sleep while a program \
                 works, that program holds a sleep inhibitor.",
        finding: None,
    };

    /// The delays of an absence's phases changed.
    SETTINGSD_DELAYS_CHANGED = {
        id: "settingsd-delays-changed",
        message_id: 0xd556_3b07_9419_48ed_add8_cd5d_5b6b_26ec,
        kind: Information,
        category: Build,
        title: "The delays of an absence changed",
        explanation: "How long an absence lasts before the panel is dimmed, \
                      the session locked, the panel blanked, the coming \
                      suspend warned of and the machine suspended follows the \
                      session's state: an inhibitor, mains or battery, a \
                      locked session. It changed, and the entry names the \
                      five delays now -- `never` for a phase that does not \
                      come.",
        remedy: "Nothing.",
        finding: None,
    };

    /// logind did not set the panel's level.
    SETTINGSD_PANEL_LEVEL_NOT_SET = {
        id: "settingsd-panel-level-not-set",
        message_id: 0x7e58_e9d9_a91e_4d33_a69e_bb39_c449_1046,
        kind: Operational,
        category: Reliability,
        title: "logind did not set the panel's brightness",
        explanation: "The settings daemon sets the panel's brightness \
                      through logind, which writes the backlight's level for \
                      the active session. logind refused or did not answer, \
                      for the reason the entry says with the level asked: \
                      the panel keeps its level, and a step the person asked \
                      is answered with the failure.",
        remedy: "Where logind says the session is not active, nothing: the \
                 session in front sets its own. Otherwise read logind's \
                 entries just before this one.",
        finding: None,
    };

    /// A call to logind or to the notification server was refused.
    SETTINGSD_CALL_REFUSED = {
        id: "settingsd-call-refused",
        message_id: 0x1fc3_a129_0e72_4599_b9d6_0347_e15c_a5c4,
        kind: Operational,
        category: Reliability,
        title: "logind or the notification server refused a call",
        explanation: "The settings daemon asks logind to lock the session, \
                      to suspend the machine or to mark the session idle, and \
                      the notification server to show or withdraw its \
                      warnings. A call was refused or not answered, for the \
                      reason the entry says, which names the call: what it \
                      asked did not happen, and the daemon goes on.",
        remedy: "Read the entries of logind or of the notification server \
                 just before this one. A lock refused leaves the session \
                 open: lock it by hand.",
        finding: None,
    };

    /// systemd did not say whether the machine is virtual: taken as not.
    SETTINGSD_VIRTUALISATION_UNKNOWN = {
        id: "settingsd-virtualisation-unknown",
        message_id: 0xe0c0_a8d4_7c86_46ea_b374_a1eb_49c2_992f,
        kind: Operational,
        category: Reliability,
        title: "systemd did not say whether the machine is virtual",
        explanation: "A virtual machine is never suspended for an absence, \
                      as GNOME does it, and the settings daemon asks systemd \
                      whether the machine is one as it starts. systemd did \
                      not answer, for the reason the entry says, and the \
                      machine is taken as no virtual one: it is suspended \
                      after an absence.",
        remedy: "Read systemd's entries just before this one; the daemon \
                 asks again when it starts again.",
        finding: None,
    };

    /// logind did not list its inhibitors: none taken as held.
    SETTINGSD_INHIBITORS_UNKNOWN = {
        id: "settingsd-inhibitors-unknown",
        message_id: 0x08a5_18dd_d64a_427d_ad7b_b1bd_5be1_791d,
        kind: Operational,
        category: Reliability,
        title: "logind did not list its inhibitors",
        explanation: "The settings daemon asks logind which inhibitors hold \
                      back the session's idleness or the machine's sleep. \
                      logind did not list them, for the reason the entry \
                      says, and none is taken as held: the session dims, \
                      locks and suspends after an absence even where a \
                      program asked it not to, until logind tells of a \
                      change.",
        remedy: "Read logind's entries just before this one.",
        finding: None,
    };

    /// logind's state could not be read: the session is locked.
    SETTINGSD_LOGIND_UNREAD = {
        id: "settingsd-logind-unread",
        message_id: 0x88ad_3071_d032_46cf_8514_f2b5_2c69_2625,
        kind: Operational,
        category: Security,
        title: "logind's state could not be read, so the session is locked",
        explanation: "The settings daemon reads logind's state -- the lid \
                      above all -- as it starts and where a signal of \
                      logind's may have been lost. It could not, for the \
                      reason the entry says, or logind said the lid is no \
                      boolean; a lid closed unseen is not to leave the \
                      session open, so the session is locked.",
        remedy: "Unlock the session. Where it repeats, read logind's \
                 entries just before this one.",
        finding: None,
    };

    /// logind did not say whether the machine is docked: taken as not.
    SETTINGSD_DOCKED_UNKNOWN = {
        id: "settingsd-docked-unknown",
        message_id: 0xfe11_05e8_8309_4b62_9232_ee13_7484_4467,
        kind: Operational,
        category: Reliability,
        title: "logind did not say whether the machine is docked",
        explanation: "A lid closed while the machine is docked -- an \
                      external display in use -- does not lock the session. \
                      logind did not say whether it is docked, for the \
                      reason the entry says, and the machine is taken as not \
                      docked: the lid closed locks the session.",
        remedy: "Unlock the session. Where it repeats, read logind's \
                 entries just before this one.",
        finding: None,
    };

    /// A backlight could not be read, and was passed over.
    SETTINGSD_BACKLIGHT_PASSED_OVER = {
        id: "settingsd-backlight-passed-over",
        message_id: 0xd270_3d62_2442_4ed4_a6d8_8eb5_d633_5a89,
        kind: Operational,
        category: Reliability,
        title: "A backlight was passed over",
        explanation: "The settings daemon chooses the panel's backlight \
                      among those the kernel lists under \
                      /sys/class/backlight, as Mutter does. One of them \
                      could not be read, for the reason the entry says with \
                      its name, and was passed over: it is never set.",
        remedy: "Nothing, where another backlight serves the panel. Where \
                 the panel's brightness cannot be set, see the backlight's \
                 driver.",
        finding: None,
    };

    /// The panel's backlight was chosen.
    SETTINGSD_PANEL_BACKLIGHT_CHOSEN = {
        id: "settingsd-panel-backlight-chosen",
        message_id: 0x43d3_b891_af71_4cbf_91df_32a7_3f3a_faa8,
        kind: Information,
        category: Build,
        title: "The panel's backlight was chosen",
        explanation: "The settings daemon chose the backlight it sets the \
                      panel's brightness by, as Mutter chooses one. The \
                      entry names it, its kind, its levels above the floor \
                      kept so that the panel never goes dark, the floor, its \
                      scale and its level now.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The machine has no backlight the daemon can set.
    SETTINGSD_NO_PANEL_BACKLIGHT = {
        id: "settingsd-no-panel-backlight",
        message_id: 0x7988_dc3a_1ef2_4ea3_ad52_0b49_f391_adbb,
        kind: Operational,
        category: Reliability,
        title: "The machine has no backlight the settings daemon can set",
        explanation: "The kernel lists no backlight under \
                      /sys/class/backlight that the settings daemon can set \
                      and read: the brightness is not offered, and an \
                      absence dims nothing. A desktop's monitor has none.",
        remedy: "Nothing, where the display has no backlight of its own. \
                 On a laptop, see the panel's driver.",
        finding: None,
    };

    /// Nothing dims, locks or suspends by idleness: the compositor's count
    /// is not there.
    SETTINGSD_IDLENESS_UNWATCHED = {
        id: "settingsd-idleness-unwatched",
        message_id: 0x5db6_99cb_0f33_4c76_89db_fbce_6aa5_6db7,
        kind: Operational,
        category: Security,
        title: "The settings daemon cannot see the person's absence",
        explanation: "The compositor counts the person's absence for the \
                      settings daemon alone, on the connection it made for \
                      the daemon it started (WAYLAND_SOCKET). It handed none, \
                      or offers no idle notifier on it -- the entry says \
                      which -- so nothing dims, locks or suspends by \
                      idleness (roadmap M22.71); the brightness, the lid and \
                      the battery's warnings are served.",
        remedy: "Nothing, where the daemon was started by hand: the session \
                 starts it with the connection. Otherwise this is a defect \
                 of atomos: report the entry.",
        finding: None,
    };

    /// Bluetooth is served at its socket.
    SETTINGSD_BLUETOOTH_SERVED = {
        id: "settingsd-bluetooth-served",
        message_id: 0x795c_901f_4ba6_440a_9992_63ee_619a_b94c,
        kind: Information,
        category: Build,
        title: "Bluetooth is served to Settings and the shell",
        explanation: "The settings daemon hosts the session's one client of \
                      BlueZ and its one pairing agent, and serves them to \
                      Settings and the shell over Varlink. The entry names \
                      the interface, served on its socket in the person's \
                      runtime directory.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Bluetooth is not served: its socket or BlueZ's bus failed.
    SETTINGSD_BLUETOOTH_NOT_SERVED = {
        id: "settingsd-bluetooth-not-served",
        message_id: 0xf1c1_d38b_78c9_45cd_9abf_39e5_d003_30c3,
        kind: Operational,
        category: Reliability,
        title: "Bluetooth is not served",
        explanation: "The settings daemon could not bind Bluetooth's socket \
                      in the person's runtime directory, or could not reach \
                      BlueZ on the system bus; the entry says which, with the \
                      cause. It serves the rest without Bluetooth: Settings' \
                      Bluetooth page says its service cannot be reached, and \
                      nothing pairs or connects from the desktop until the \
                      daemon starts again.",
        remedy: "Where the runtime directory cannot be written, the \
                 session is broken: log out and in again. Where BlueZ \
                 cannot be reached, see that the system bus runs.",
        finding: None,
    };

    /// A round of the Bluetooth service failed: the next rests.
    SETTINGSD_BLUETOOTH_ROUND_FAILED = {
        id: "settingsd-bluetooth-round-failed",
        message_id: 0x0d97_5e4a_f6e8_4284_a391_394a_8ec7_4862,
        kind: Operational,
        category: Reliability,
        title: "A round of Bluetooth's client failed",
        explanation: "The settings daemon's client of BlueZ failed in a \
                      round: the system bus failed, or what BlueZ said could \
                      not be read -- the entry says why. The next round \
                      waits five seconds, since a failure that repeats would \
                      come again at once; Settings sees no change \
                      meanwhile.",
        remedy: "Nothing, where it is rare. Where it repeats, read BlueZ's \
                 entries (bluetooth.service) and the system bus's.",
        finding: None,
    };

    /// A pairing could not be withdrawn as the session was locked.
    SETTINGSD_BLUETOOTH_PAIRING_NOT_WITHDRAWN = {
        id: "settingsd-bluetooth-pairing-not-withdrawn",
        message_id: 0x76dd_8165_07f0_4e70_95d0_5f22_3737_f027,
        kind: Operational,
        category: Security,
        title: "A pairing could not be withdrawn as the session was locked",
        explanation: "As the session is locked, or another session comes to \
                      the front, everything that could bond a device is \
                      withdrawn from BlueZ: the machine's visibility, a \
                      search, a pairing under way. BlueZ refused a \
                      withdrawal or did not answer, for the reason the entry \
                      says. Every call that would bond a device is refused \
                      all the same until the session is the person's again; \
                      what BlueZ itself still holds may run out by its own \
                      time.",
        remedy: "Where it repeats, read BlueZ's entries (bluetooth.service). \
                 `bluetoothctl show` says whether the machine is still \
                 visible.",
        finding: None,
    };

    /// Nothing pairs: the session is held as locked.
    SETTINGSD_BLUETOOTH_PAIRING_WITHHELD = {
        id: "settingsd-bluetooth-pairing-withheld",
        message_id: 0x2931_a151_06a1_4b6b_abb3_40cf_69c1_aa78,
        kind: Operational,
        category: Security,
        title: "Bluetooth pairs nothing while the session is locked",
        explanation: "The session was locked, or is no longer the active one \
                      of its seat: the Bluetooth service holds it as locked, \
                      and refuses every call that could bond a device until \
                      it is the person's again (Q-594). Calls answered from \
                      now on are answered so.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Pairing may be asked again: the session is held as unlocked.
    SETTINGSD_BLUETOOTH_PAIRING_ALLOWED = {
        id: "settingsd-bluetooth-pairing-allowed",
        message_id: 0x4289_69a7_cca3_4472_803c_38bf_be50_df6d,
        kind: Operational,
        category: Security,
        title: "Bluetooth may pair again",
        explanation: "The session is unlocked and the active one of its \
                      seat again: the Bluetooth service holds it as \
                      unlocked, and Settings may ask it to pair a device \
                      again. Calls answered from now on are answered so.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The Bluetooth service could not take a connection.
    SETTINGSD_BLUETOOTH_CONNECTION_NOT_TAKEN = {
        id: "settingsd-bluetooth-connection-not-taken",
        message_id: 0x4a47_d6df_fd89_443b_a63f_1219_78fc_36d1,
        kind: Operational,
        category: Reliability,
        title: "The Bluetooth service could not take a connection",
        explanation: "The Bluetooth service could not take a connection on \
                      its socket, or the kernel could not say who made it -- \
                      the entry says why. The caller, Settings or the shell, \
                      finds the service unreachable and asks again; the \
                      service tries again at its next round. At the error \
                      level the process has most often run out of open \
                      files.",
        remedy: "Where it repeats, see what holds the settings daemon's \
                 descriptors (/proc/PID/fd), and report the entry.",
        finding: None,
    };

    /// A caller's unit could not be read: it may not pair.
    SETTINGSD_BLUETOOTH_CALLER_UNPLACED = {
        id: "settingsd-bluetooth-caller-unplaced",
        message_id: 0x9254_c62b_270e_4817_91f2_88be_ef1c_913f,
        kind: Operational,
        category: Security,
        title: "A Bluetooth caller's unit could not be read",
        explanation: "Only Settings, by its own unit, may pair a device; the \
                      Bluetooth service reads each caller's unit from its \
                      control group as it connects. A caller's could not be \
                      read, for the reason the entry says: it is served, \
                      but may not pair.",
        remedy: "Nothing, where the caller is no Settings. Where Settings \
                 cannot pair, start it again from its launcher.",
        finding: None,
    };

    /// A connection to the Bluetooth service was ended as soon as it was
    /// taken.
    SETTINGSD_BLUETOOTH_CONNECTION_REFUSED = {
        id: "settingsd-bluetooth-connection-refused",
        message_id: 0x07b6_fb05_e0aa_4c0b_8469_6a4d_dc11_b3eb,
        kind: Operational,
        category: Security,
        title: "A connection to the Bluetooth service was refused",
        explanation: "The Bluetooth service serves the person's own \
                      processes alone, and of the apps only Settings, and \
                      holds a bounded number of connections. A connection \
                      was ended as soon as it was taken, for the reason the \
                      entry says: another user's process, an app other than \
                      Settings -- an app uses Bluetooth only once the person \
                      allows it --, a process in the apps' slice outside any \
                      app's unit, or as many connections held already.",
        remedy: "Nothing, where the caller is not meant to use Bluetooth. \
                 Where the connections are all held, see which program \
                 holds them.",
        finding: None,
    };

    /// A search for devices could not be started or stopped.
    SETTINGSD_BLUETOOTH_SEARCH_NOT_CHANGED = {
        id: "settingsd-bluetooth-search-not-changed",
        message_id: 0x7fd9_25cb_da30_4099_aa80_d929_c816_9884,
        kind: Operational,
        category: Reliability,
        title: "A Bluetooth search could not be started or stopped",
        explanation: "The Bluetooth service searches for devices on an \
                      adapter while a caller asks for it and the adapter is \
                      on, and no longer. BlueZ refused to start or to stop \
                      the search on the adapter the entry names, for the \
                      reason it says. A search not started is tried again \
                      once the adapter is switched off and on.",
        remedy: "Switch the adapter off and on in Settings. Where it \
                 repeats, read BlueZ's entries (bluetooth.service).",
        finding: None,
    };

    /// A connection to the Bluetooth service was ended for a fault.
    SETTINGSD_BLUETOOTH_CONNECTION_ENDED = {
        id: "settingsd-bluetooth-connection-ended",
        message_id: 0xc76b_f884_d087_4e72_a413_838c_0046_19b5,
        kind: Operational,
        category: Reliability,
        title: "A connection to the Bluetooth service was ended",
        explanation: "The Bluetooth service ended a caller's connection for \
                      the fault the entry says: the caller sent what it may \
                      not -- a message too long, a reply where calls are \
                      answered -- or its socket failed. A caller that hung \
                      up is no fault, and is not said. The caller connects \
                      again where it needs the service.",
        remedy: "Nothing, where it is rare. Where it repeats for one \
                 caller, report the entry as a defect of atomos.",
        finding: None,
    };

    /// The daemon speaks to the sound server.
    SETTINGSD_SOUND_SERVER_REACHED = {
        id: "settingsd-sound-server-reached",
        message_id: 0xf386_0f06_556e_42e3_8044_49dd_e83d_9ec2,
        kind: Information,
        category: Build,
        title: "The settings daemon speaks to the sound server",
        explanation: "The settings daemon reaches the person's sound server \
                      -- PipeWire's own daemon, at pipewire-0 in their \
                      runtime directory -- to show and set the volume of \
                      the output and the input in the quick settings. It \
                      connected, and reads the devices and volumes the \
                      daemon and its session manager, WirePlumber, say.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The sound server is not reached: the sound is not known until it is
    /// tried again.
    SETTINGSD_SOUND_SERVER_UNREACHED = {
        id: "settingsd-sound-server-unreached",
        message_id: 0xd1c0_1551_3a5a_4064_a49b_73b1_edb1_d391,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon could not reach the sound server",
        explanation: "The settings daemon could not connect to the sound \
                      server's socket, PipeWire's pipewire-0, for the \
                      cause the entry names: it is not there, refused the \
                      connection, or its backlog is full. Until it is tried \
                      again, after the wait the entry names and then at \
                      doubling intervals up to its longest, nothing is \
                      known of the sound: the quick settings show no \
                      volume, and a change the person asks is refused.",
        remedy: "Nothing, where the session is starting. Otherwise see \
                 whether the person's instances of the system's \
                 pipewire@.service and wireplumber@.service, named by \
                 their user ID, run, and read their entries.",
        finding: None,
    };

    /// The session with the sound server ended: it is reached again.
    SETTINGSD_SOUND_SESSION_ENDED = {
        id: "settingsd-sound-session-ended",
        message_id: 0x7fd8_96b1_232a_4fe7_9827_50d7_9817_ed94,
        kind: Operational,
        category: Reliability,
        title: "The settings daemon's session with the sound server ended",
        explanation: "The settings daemon's session with the sound server \
                      ended, for the reason the entry says: the server ended \
                      the connection, did not answer a request within its \
                      deadline, sent what breaks the protocol or refused \
                      the session's own requests, read nothing of what \
                      waited for it, or the socket failed. A server that had \
                      said its state -- restarted -- is reached again at \
                      once, at most once in the first wait; otherwise it is \
                      tried again after the next wait. Meanwhile nothing is \
                      known of the sound, and a change asked is refused.",
        remedy: "Nothing, where the sound server was restarted. Where the \
                 entries go on, read the entries of the person's instances \
                 of the system's pipewire@.service and \
                 wireplumber@.service, named by their user ID.",
        finding: None,
    };

    /// The sound server refused a change of a volume or a device: what it
    /// holds is read again.
    SETTINGSD_SOUND_CHANGE_REFUSED = {
        id: "settingsd-sound-change-refused",
        message_id: 0xc6cb_77a3_e576_4847_94c3_6879_2ed0_2eb6,
        kind: Operational,
        category: Reliability,
        title: "The sound server refused a change",
        explanation: "The settings daemon asked the sound server to change a \
                      volume, a mute or the device in use, as the person \
                      asked in the quick settings or the Settings, and the \
                      server refused it with the error the entry names: \
                      what it holds is read again, and the quick settings \
                      show it.",
        remedy: "Nothing, where the device had gone. Where it repeats, read \
                 the entries of the person's instances of the system's \
                 pipewire@.service and wireplumber@.service, named by \
                 their user ID.",
        finding: None,
    };
}

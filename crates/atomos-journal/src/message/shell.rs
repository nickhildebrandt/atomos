// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-shell, the atomos Desktop's shell: one component
//! per process -- the top bar, the overview with its dock, the window
//! switcher, the close dialog -- each started by a unit of the person's
//! session. Its translations not bound and its worker's panic are said as
//! every app's are ([`super::desktop`]).

use super::declaration::messages;

messages! {
    /// A component of the shell could not start, and ended failed.
    SHELL_COMPONENT_NOT_STARTED = {
        id: "shell-component-not-started",
        message_id: 0xaf1b_125f_337b_443e_817b_bd2d_07e7_7241,
        kind: Operational,
        category: Reliability,
        title: "A component of the shell could not start",
        explanation: "Each component of the shell -- the top bar, the \
                      overview, the window switcher, the close dialog -- is \
                      started by a unit of the person's session \
                      (atomos-shell-<role>.service) with its role as its one \
                      argument, and connects to the compositor's socket \
                      WAYLAND_DISPLAY names. This one ended failed before it \
                      showed anything, for the reason the entry says: its \
                      command line named no role, the compositor's socket \
                      was not named or could not be connected to, the \
                      compositor's connection could not be taken up, or the \
                      top bar's clock could not be started. Its unit starts \
                      it again, each time after a longer pause, and the part \
                      of the desktop it draws is missing until one start \
                      succeeds.",
        remedy: "Where the compositor has ended, the session starts it \
                 again, and the component with it: read the compositor's \
                 entries before this one. A command line without a role, or \
                 a unit that names no socket, is a defect of atomos: report \
                 the entry.",
        finding: None,
    };

    /// The compositor's connection a component ran on ended, and the
    /// component with it.
    SHELL_COMPOSITOR_CONNECTION_LOST = {
        id: "shell-compositor-connection-lost",
        message_id: 0xc770_fb1a_2d07_494d_9031_e204_b8c0_5ed9,
        kind: Operational,
        category: Reliability,
        title: "A component of the shell lost the compositor's connection",
        explanation: "A component of the shell learns the windows, the \
                      workspaces and the focus over its own connection to \
                      the compositor, and asks the compositor over it. The \
                      connection ended, the compositor said something the \
                      component could not take, or it granted the process no \
                      role of the shell's, as it grants one to a component's \
                      own unit alone -- the entry says which -- and the \
                      component ended failed. Its unit starts it again; the \
                      part of the desktop it draws is missing meanwhile.",
        remedy: "Where the compositor ended, nothing: the session starts it \
                 again, and the component with it. Where a person started \
                 atomos-shell by hand, nothing: only its unit is granted a \
                 role. Where the entry names a message the component could \
                 not take, report it as a defect of atomos.",
        finding: None,
    };

    /// A component was handed a settings' directory that is not the
    /// person's own, and runs on the settings' defaults.
    SHELL_SETTINGS_NOT_OWN = {
        id: "shell-settings-not-own",
        message_id: 0xe2b2_5ff1_2951_4318_9f2d_44b1_7964_522f,
        kind: Operational,
        category: Security,
        title: "A component of the shell was handed settings that are not the person's",
        explanation: "A component's unit hands it the person's settings' \
                      directory (dconf, in her configuration directory) \
                      read-only. The component judges the directory it was \
                      handed -- its owner and its type, never the path that \
                      led to it -- and this one is not the person's own: \
                      another account's, root's, or something other than a \
                      directory, as a link she laid where her directory \
                      would be can make it. Nothing in it is read: the \
                      component runs on the settings' defaults, and shows \
                      none of her choices -- the clock's format, the \
                      battery's percentage -- until it is started with her \
                      own directory. The entry says why it is not hers, \
                      never where it lies.",
        remedy: "Make ~/.config/dconf the person's own directory again -- \
                 remove a link laid in its place -- and end the session and \
                 log in again, or restart the component's unit.",
        finding: None,
    };

    /// A bus a component needs could not be reached: what it serves of
    /// that bus is missing.
    SHELL_BUS_NOT_REACHED = {
        id: "shell-bus-not-reached",
        message_id: 0x835c_c8aa_0a75_45e6_8daf_f011_bc60_1e7e,
        kind: Operational,
        category: Reliability,
        title: "A component of the shell could not reach a bus",
        explanation: "A component of the shell reaches the session bus for \
                      the providers of the top bar and the overview's search, \
                      for the dock's progress and the apps it starts, and \
                      for the quick settings' owners, and the system bus for \
                      logind's Suspend. The bus the entry names could not be \
                      reached, for the reason it says, and what the \
                      component serves over it is missing until it starts \
                      again: no provider's items or results, no progress on \
                      the dock and no app started from it, or quick settings \
                      without their owners.",
        remedy: "See whether the bus the entry names runs -- the person's \
                 in her session, where DBUS_SESSION_BUS_ADDRESS names it, or \
                 the system's -- then restart the component's unit.",
        finding: None,
    };

    /// A request to the compositor could not be put on the wire, and was
    /// dropped.
    SHELL_REQUEST_NOT_SENT = {
        id: "shell-request-not-sent",
        message_id: 0x6237_f0d0_a07e_46d6_85b5_2154_d593_4886,
        kind: Operational,
        category: Reliability,
        title: "A request of the shell to the compositor was dropped",
        explanation: "The shell asks the compositor to activate an app's \
                      window by the app's identifier, which the Wayland \
                      protocol carries as a string. The identifier the entry \
                      names cannot be carried -- it holds a NUL -- and the \
                      request was dropped: the app was not brought to the \
                      front. The shell goes on.",
        remedy: "An identifier holding a NUL comes from an app's or a \
                 desktop entry's defect: report the entry, with the app it \
                 names.",
        finding: None,
    };

    /// A window's caption in the overview could not be handed to the
    /// compositor, and shows as it was.
    SHELL_CAPTION_NOT_HANDED = {
        id: "shell-caption-not-handed",
        message_id: 0xd096_a031_5adb_40a1_97ae_ea27_e43a_357d,
        kind: Operational,
        category: Reliability,
        title: "A window's caption could not be handed to the compositor",
        explanation: "The overview draws each window's icon and title as \
                      pictures it hands the compositor, which moves them with \
                      their window at every frame. The compositor offers no \
                      surface, shared memory or viewport to hand them with, \
                      or the picture's memory could not be made or written \
                      -- the entry says which, with the cause -- and the \
                      caption shows what it showed before, or nothing, until \
                      the next picture is handed.",
        remedy: "Where the machine is short of memory, free some. \
                 Otherwise report the entry as a defect of atomos.",
        finding: None,
    };

    /// An update of an app's launcher entry -- its count, its progress --
    /// was refused, and the dock shows it as before.
    SHELL_LAUNCHER_UPDATE_REFUSED = {
        id: "shell-launcher-update-refused",
        message_id: 0xa643_3d47_b717_45bb_bbac_c9c3_3824_b893,
        kind: Operational,
        category: Security,
        title: "An update of an app's launcher entry was refused",
        explanation: "An app shows a count, its progress or its urgency on \
                      the dock by the signal com.canonical.Unity.LauncherEntry \
                      Update on the session bus. An update was not of the \
                      signal's signature (s a{sv}), or one of its values was \
                      out of its range -- the entry says which -- and was \
                      dropped: the dock shows what the app said before.",
        remedy: "Nothing on this machine: the app that sent it says its \
                 updates wrongly. Where it is an app of atomos, report the \
                 entry as a defect.",
        finding: None,
    };

    /// Who sent an update of a launcher entry could not be told, and its
    /// updates set no app's entry.
    SHELL_LAUNCHER_SENDER_UNTOLD = {
        id: "shell-launcher-sender-untold",
        message_id: 0xc709_60d4_a1d6_4b9d_8d26_7e75_4147_65f6,
        kind: Operational,
        category: Security,
        title: "Who sent a launcher entry's update could not be told",
        explanation: "An update of an app's launcher entry sets the entry of \
                      the app its sender runs as, and no other: at a \
                      sender's first update the shell asks the bus who it \
                      is, and reads the unit its process runs in. The bus \
                      did not answer, or the unit could not be read or the \
                      process had ended -- the entry says which, with the \
                      cause -- so the sender's updates set no app's entry: \
                      the dock shows what the app said before.",
        remedy: "Nothing, where the sender had ended. Where an app's count \
                 or progress never shows, see that the app runs in its own \
                 unit of the person's service manager, and report the \
                 entry with the app it names.",
        finding: None,
    };

    /// The sender of a launcher entry's updates was found to run as an
    /// app: its updates set that app's entry.
    SHELL_LAUNCHER_SENDER_KNOWN = {
        id: "shell-launcher-sender-known",
        message_id: 0x45eb_260a_c630_4da7_915f_5f59_7c5b_cd4b,
        kind: Information,
        category: Build,
        title: "A launcher entry's sender runs as an app",
        explanation: "At a sender's first update of a launcher entry the \
                      shell asked the bus who it is and read the unit its \
                      process runs in: it runs as the app the entry names, \
                      and its updates set that app's entry on the dock, and \
                      no other's.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An app the person asked for could not be started.
    SHELL_APP_NOT_STARTED = {
        id: "shell-app-not-started",
        message_id: 0xbdcd_7361_81df_4bd5_b11c_6a21_1abd_dbb8,
        kind: Operational,
        category: Reliability,
        title: "An app the person asked the shell for could not be started",
        explanation: "The shell starts the app a person chose -- in the \
                      overview, on the dock, or the Settings from the quick \
                      settings -- by D-Bus activation or as its desktop \
                      entry says. The start failed, for the reason the entry \
                      says, and the app did not open; the overview told the \
                      person so where it was still open.",
        remedy: "Try the app again. Where it fails again, start it from a \
                 terminal to see why, and report the entry where the app is \
                 one of atomos's.",
        finding: None,
    };

    /// A provider of the top bar or the overview's search did not answer,
    /// or answered what could not be read.
    SHELL_PROVIDER_NOT_ANSWERED = {
        id: "shell-provider-not-answered",
        message_id: 0x7049_0996_3de2_48fe_ade2_74bb_f954_fd74,
        kind: Operational,
        category: Reliability,
        title: "A provider of the shell did not answer",
        explanation: "The shell asks the providers an image declares -- the \
                      apps and services that offer items to the top bar and \
                      the date menu, and results to the overview's search -- \
                      over the session bus, each within its deadline. The \
                      provider the entry names refused, did not answer in \
                      time, or answered what could not be read, and what it \
                      would have shown is missing: its items keep what it \
                      said before, its results are not shown.",
        remedy: "Nothing, where the provider was busy: the shell asks again \
                 at the next change or search. Where the entry names an \
                 answer that could not be read, report it as a defect of the \
                 provider.",
        finding: None,
    };

    /// What the person chose of a provider -- an item's action, a search
    /// result -- could not be done.
    SHELL_PROVIDER_ACTION_FAILED = {
        id: "shell-provider-action-failed",
        message_id: 0xb050_e8fc_ef06_4f7b_b826_49db_c3e6_19e6,
        kind: Operational,
        category: Reliability,
        title: "What the person chose of a provider could not be done",
        explanation: "A provider's item or search result is acted on by its \
                      provider: the shell asks it over the session bus to run \
                      the action the person chose, or to open the result. The \
                      provider the entry names refused, or did not answer, \
                      and nothing was done.",
        remedy: "Try it again. Where the provider keeps refusing, report the \
                 entry as a defect of the provider.",
        finding: None,
    };

    /// The shell's bus name is another's: Do Not Disturb is not known.
    SHELL_NAME_NOT_OWNED = {
        id: "shell-name-not-owned",
        message_id: 0xb725_3f6c_4bf3_48d3_8a06_e7ef_9740_bfb1,
        kind: Operational,
        category: Reliability,
        title: "The shell does not own its name on the session bus",
        explanation: "The top bar asks for the name de.ts13.atomos.Shell on \
                      the session bus as it starts, and the notification \
                      daemon tells Do Not Disturb and the unread count to that \
                      name's owner alone. The name could not be asked for, is \
                      held by another connection, or was lost -- the entry \
                      says which -- and the quick settings show Do Not Disturb \
                      as not known until the bus hands the name to the top \
                      bar.",
        remedy: "Another process holding the name is a second shell or a \
                 program that pretends to be one: end it, and the bus hands \
                 the name over. Otherwise restart the top bar's unit.",
        finding: None,
    };

    /// An owner of a quick setting refused or did not answer, and the
    /// quick settings show what they showed.
    SHELL_QUICK_SETTING_NOT_ANSWERED = {
        id: "shell-quick-setting-not-answered",
        message_id: 0xad44_04e6_0427_4645_a143_fffe_244a_fc89,
        kind: Operational,
        category: Reliability,
        title: "An owner of a quick setting refused or did not answer",
        explanation: "The quick settings show and change what their owners \
                      hold -- the brightness the settings daemon's, Do Not \
                      Disturb the notification daemon's, the power menu \
                      logind's and the session manager's -- and start the \
                      Settings. A call to the owner the entry names was \
                      refused, or not answered, for the reason it says, and \
                      changed nothing: the quick settings show what the \
                      owners said before, and a change the person asked for \
                      is shown undone. No owner that is not running is \
                      started for a call.",
        remedy: "Nothing, where the owner was ending or starting: the quick \
                 settings ask again as they open. Where an action of the \
                 power menu was refused, the person may not be allowed it: \
                 see the polkit rules. Otherwise report the entry.",
        finding: None,
    };

    /// Keeping awake was asked with no application to hold it in: nothing
    /// is held, and the toggle stays off.
    SHELL_KEEP_AWAKE_NOT_HELD = {
        id: "shell-keep-awake-not-held",
        message_id: 0xb15c_32dd_7e63_4971_b44e_f1ed_473b_b5e4,
        kind: Operational,
        category: Reliability,
        title: "Keeping the machine awake was asked, and nothing is held",
        explanation: "The quick settings' Keep awake holds the screen's \
                      blanking and the machine's sleep off by an inhibition \
                      the top bar's application holds in the session. It was \
                      turned on while the top bar had no application \
                      registered on the session bus -- none named yet, gone, \
                      or one GTK has no session for -- so nothing is held, \
                      and the toggle stays off: the screen blanks and the \
                      machine sleeps as configured.",
        remedy: "Turn Keep awake on again once the top bar has started; \
                 where it stays off, restart the top bar's unit and report \
                 the entry.",
        finding: None,
    };

    /// The clock's timer could not be set or read, and the clock may tick
    /// late.
    SHELL_CLOCK_TIMER_FAILED = {
        id: "shell-clock-timer-failed",
        message_id: 0xedcf_f495_0297_42c8_9d42_5b6a_cee6_4ab5,
        kind: Operational,
        category: Reliability,
        title: "The top bar's clock timer could not be set or read",
        explanation: "The top bar's clock ticks by a timer of the kernel's, \
                      set to the next minute or second of the wall clock and \
                      fired again when the time is set. The kernel refused \
                      to set or read it, with the error the entry says: the \
                      clock may show the time late until the next tick that \
                      succeeds.",
        remedy: "Where the machine is short of memory, free some; \
                 otherwise report the entry as a defect of atomos.",
        finding: None,
    };

    /// The machine's zone is not followed: the clock may show another
    /// zone's time.
    SHELL_ZONE_NOT_FOLLOWED = {
        id: "shell-zone-not-followed",
        message_id: 0x5ab6_bb02_ad91_4ec5_a13a_0e76_caca_cf7b,
        kind: Operational,
        category: Reliability,
        title: "The top bar's clock does not follow the machine's zone",
        explanation: "The top bar's clock shows the time in the machine's \
                      time zone (/etc/localtime), and reads it again whenever \
                      it changes. The file could not be watched, or the zone \
                      could not be read -- the entry says which -- and the \
                      clock keeps the zone it had: after a change of the \
                      machine's zone it shows the time of the one before.",
        remedy: "See that /etc/localtime names a zone the machine carries; \
                 then restart the top bar's unit.",
        finding: None,
    };

    /// The power menu's entries, said once what changed them settled.
    SHELL_POWER_MENU_ENTRIES = {
        id: "shell-power-menu-entries",
        message_id: 0x2f49_904c_c384_4c89_bf94_75fd_2110_057d,
        kind: Information,
        category: Build,
        title: "The power menu offers the entries the entry names",
        explanation: "The top bar's power menu shows suspend, restart, \
                      power off and log out, each offered or held back with \
                      the reason logind gave. Whenever what it offers \
                      changes, once the change has settled, the top bar \
                      says the entries as the person sees them: the one \
                      record of what a person was offered.",
        remedy: "Nothing: the entry records what the menu offered.",
        finding: None,
    };

    /// The session manager answered whether an end is served in a shape
    /// the shell does not read, and the power menu offers none of it.
    SHELL_POWER_ANSWER_UNREAD = {
        id: "shell-power-answer-unread",
        message_id: 0x54ab_3635_5e7b_4e0f_b5c1_c003_7398_8cba,
        kind: Operational,
        category: Reliability,
        title: "The session manager's answer to the power menu could not be read",
        explanation: "The power menu asks the session manager whether it \
                      serves the session's ends -- restart, power off, log \
                      out -- and gnome-session answers with one unsigned \
                      number, (u). The session manager answered with the \
                      other shape the entry names, so the menu reads the end \
                      as not served and offers none of the session's ends; \
                      suspending stays logind's.",
        remedy: "See which program owns org.gnome.SessionManager on the \
                 session bus: atomos's session manager answers as \
                 gnome-session does. Where it is atomos's, report the entry \
                 as a defect of atomos.",
        finding: None,
    };

    /// The session manager came onto the session bus or left it, and the
    /// power menu asks it again or offers none of the session's ends.
    SHELL_SESSION_MANAGER_TURNED = {
        id: "shell-session-manager-turned",
        message_id: 0xe506_8071_d5a0_459f_8e42_d861_b2d2_a96b,
        kind: Operational,
        category: Reliability,
        title: "The session manager came onto the session bus or left it",
        explanation: "The power menu's restart, power off and log out are \
                      the session manager's, and what holds them off is \
                      read from it. The entry says whether the session \
                      manager's name gained an owner -- the menu then asks \
                      it what it offers and what holds the end off -- or \
                      lost it, and the menu offers none of the session's \
                      ends until it is back.",
        remedy: "Nothing, where the session was starting or ending. Where \
                 the session manager left a running session, read its unit's \
                 entries before this one.",
        finding: None,
    };
}

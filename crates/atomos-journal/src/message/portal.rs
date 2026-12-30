// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-portal, atomos's own portal front end (decision
//! 0227): its end, the Settings portal and the person's settings it reads
//! from dconf, the messages its connection let go, each file an app asked
//! it to move to the trash, the callers of the monitors it could not tell,
//! and the machine's network, memory and power where it could not follow
//! them.

use super::declaration::messages;

messages! {
    /// The portal could not serve, or its session bus failed, and it ended.
    PORTAL_ENDED = {
        id: "portal-ended",
        message_id: 0xdc4b_b999_8b69_4030_a5d8_0499_8e04_a168,
        kind: Operational,
        category: Reliability,
        title: "The portal ended",
        explanation: "atomos-portal, the person's atomos-portal.service, \
                      ended with a failure, for the reason the entry says: \
                      DBUS_SESSION_BUS_ADDRESS names no session bus, the \
                      bus could not be reached, dconf's notices could not be \
                      followed, org.freedesktop.portal.Desktop is held by \
                      another program or could not be taken, or the bus \
                      failed while it served. Until an app asks the bus for \
                      the portal again, which starts it, apps read the \
                      person's settings themselves and move no file to the \
                      trash through it.",
        remedy: "Where another program holds org.freedesktop.portal.Desktop \
                 -- another portal front end, as xdg-desktop-portal -- end \
                 it: one front end serves a session. Where the bus failed, \
                 read dbus-broker's entries just before this one.",
        finding: None,
    };

    /// The compiled schemas could not be read: the Settings portal is not
    /// served at all.
    PORTAL_SETTINGS_NOT_SERVED = {
        id: "portal-settings-not-served",
        message_id: 0x0d36_1b4e_c3d4_484a_919a_8609_6548_af39,
        kind: Operational,
        category: Reliability,
        title: "The Settings portal is not served",
        explanation: "The portal reads the person's settings through the \
                      desktop's compiled GSettings schemas, \
                      /usr/share/glib-2.0/schemas/gschemas.compiled, which \
                      could not be read or are damaged, for the reason the \
                      entry says. The Settings portal is not served at all, \
                      so that a toolkit reads the person's settings itself \
                      rather than taking a setting the portal leaves out as \
                      its own default; the Trash portal is served still.",
        remedy: "The image lays the schemas: where they are missing or \
                 damaged, the image is -- update it or install it again.",
        finding: None,
    };

    /// The dconf profile could not be read: the person's settings are
    /// served as the schemas' defaults.
    PORTAL_SETTINGS_DEFAULTS = {
        id: "portal-settings-defaults",
        message_id: 0x5cbd_07b2_a1e3_4cbe_ac76_929b_0731_40a7,
        kind: Operational,
        category: Reliability,
        title: "The person's settings are served as the schemas' defaults",
        explanation: "The portal reads the person's settings from the \
                      databases the dconf profile names, as GSettings does. \
                      The profile could not be read, or names what the \
                      portal does not read, for the reason the entry says, \
                      and every setting is served as its schema's default: \
                      apps show the desktop's defaults, not what the person \
                      chose. It is said once, and again only after the \
                      profile was read in between.",
        remedy: "See the profile the entry names -- DCONF_PROFILE, or \
                 /etc/dconf/profile/user -- and mend it; the portal reads it \
                 again when dconf next says it wrote the person's settings.",
        finding: None,
    };

    /// A dconf database could not be read, and is taken as empty.
    PORTAL_SETTINGS_DATABASE_UNREAD = {
        id: "portal-settings-database-unread",
        message_id: 0xc6fc_dea9_9636_4b95_9bd7_877d_98a1_6e80,
        kind: Operational,
        category: Reliability,
        title: "A dconf database is read as empty",
        explanation: "One of the databases the dconf profile names -- the \
                      person's own, a site's or a lock's -- could not be \
                      read, is larger than the portal reads, or is damaged, \
                      as the entry says, and is taken as empty: the settings \
                      it holds are served from the databases beneath it or \
                      the schemas' defaults. It is said once, and again only \
                      after the database was read in between.",
        remedy: "Where the person's own database, ~/.config/dconf/user, is \
                 damaged, move it aside: the person's settings start anew \
                 from the defaults. A site's database is the image's: \
                 update it or install it again.",
        finding: None,
    };

    /// Messages were let go while the portal waited for an answer: it asks
    /// again who holds dconf's name and reads the settings again.
    PORTAL_MESSAGES_LET_GO = {
        id: "portal-messages-let-go",
        message_id: 0x28c2_ca54_cb25_4ac1_a615_dbf1_81f4_1650,
        kind: Operational,
        category: Reliability,
        title: "Messages to the portal were let go while it waited",
        explanation: "While the portal waited for an answer on the session \
                      bus, more came than its connection keeps, and the \
                      number of messages the entry names was let go: a \
                      call among them is never answered, and the caller's \
                      own time ends it. What was let go may have been \
                      dconf's notice or its name changing hands, so the \
                      portal asks again who holds dconf's name and reads the \
                      settings again.",
        remedy: "Nothing, where it happens now and then. Where it happens \
                 often, a program on the session bus sends the portal more \
                 than it asks: find it in dbus-broker's entries.",
        finding: None,
    };

    /// A file was not moved to the trash: who asked could not be told.
    PORTAL_TRASH_CALLER_UNKNOWN = {
        id: "portal-trash-caller-unknown",
        message_id: 0x6b74_d6e4_b6de_4abd_845f_4a0f_71aa_900d,
        kind: Operational,
        category: Security,
        title: "A file was not trashed, as the caller could not be told",
        explanation: "The portal moves a file to the trash in the name of \
                      the app that asks, which it tells by the unit the \
                      caller runs in, as the bus and the kernel say it. That \
                      could not be told, for the reason the entry says: the \
                      bus did not answer, the caller runs as another user, \
                      or it runs in no app's unit -- a login's process, or a \
                      unit of the apps' slice that is no app. The call was \
                      refused as AccessDenied, and the file stays where it \
                      is.",
        remedy: "Start the app as the desktop starts it -- from the \
                 overview, or by its desktop file -- so that it runs in a \
                 unit of its own.",
        finding: None,
    };

    /// A file was moved to the person's trash.
    PORTAL_FILE_TRASHED = {
        id: "portal-file-trashed",
        message_id: 0x510d_cbb7_b30f_452f_b133_67a8_a8a5_93b8,
        kind: Operational,
        category: Build,
        title: "A file was moved to the trash",
        explanation: "The app the entry names handed the portal a file, and \
                      the portal moved it to the person's trash, from which \
                      the person may put it back. The entry does not name \
                      the file: no document's name enters the journal.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A file an app asked to be trashed was not.
    PORTAL_FILE_NOT_TRASHED = {
        id: "portal-file-not-trashed",
        message_id: 0x9c9a_c8e6_f5ae_43b6_993f_d47c_e1f2_4bf0,
        kind: Operational,
        category: Reliability,
        title: "A file an app asked to be trashed was not",
        explanation: "The app the entry names handed the portal a file to \
                      move to the trash, and it was not, for the reason the \
                      entry says: the descriptor names no file the portal \
                      may move -- one opened for writing alone, a link, a \
                      file the app may not write, one that is no longer at \
                      its path -- or the trash could not be made, is on \
                      another file system, or has no free name. The app was \
                      answered that nothing was trashed, and the file stays \
                      where it is.",
        remedy: "Where the trash is on another file system, delete the file \
                 instead, or move it to that disk's own trash. Otherwise read \
                 the reason: a file the app may not write is not the app's \
                 to trash.",
        finding: None,
    };

    /// A call of the network's, the proxies' or the monitors' portal was
    /// refused, as its caller could not be told.
    PORTAL_CALLER_REFUSED = {
        id: "portal-caller-refused",
        message_id: 0x0b09_f8f6_aafc_4814_af28_96c8_3118_28f0,
        kind: Operational,
        category: Security,
        title: "A call of the portal was refused, as its caller could not be told",
        explanation: "The portal answers whether the machine has a network, \
                      whether it reaches a host and which proxy a URI is \
                      reached through to every caller it can tell by the \
                      unit it runs in, as the bus and the kernel say it: an \
                      app, a development environment, or a process of the \
                      person's own. This caller could not be told, for the \
                      reason the entry says: the bus did not answer, it runs \
                      as another user, or in no app's unit where apps run. \
                      The call was refused as AccessDenied.",
        remedy: "Start the program as the desktop starts it -- from the \
                 overview, by its desktop file, or inside its environment \
                 -- so that it runs in a unit of its own.",
        finding: None,
    };

    /// The kernel's links and routes could not be read.
    PORTAL_NETWORK_UNREAD = {
        id: "portal-network-unread",
        message_id: 0x065e_1d41_960a_48da_a261_3d8a_9148_6c9f,
        kind: Operational,
        category: Reliability,
        title: "The portal could not read the machine's network",
        explanation: "The portal tells programs whether the machine has a \
                      way to the networks beyond it from the kernel's links \
                      and routes, which it reads again at each change the \
                      kernel announces. They could not be read, for the \
                      reason the entry says, and the portal answers as it \
                      last read them -- the network unavailable, where it \
                      never read them -- until a reading succeeds.",
        remedy: "Read the kernel's refusal the entry names: the portal \
                 needs a route netlink socket, which every process may open.",
        finding: None,
    };

    /// The machine's memory pressure could not be followed.
    PORTAL_MEMORY_UNWATCHED = {
        id: "portal-memory-unwatched",
        message_id: 0x9de9_b392_a69c_40bf_9de8_26c4_0fc6_9efd,
        kind: Operational,
        category: Reliability,
        title: "The portal does not follow the machine's memory pressure",
        explanation: "The portal warns programs when the machine runs short \
                      of memory, by triggers written into the kernel's \
                      pressure stall information, the machine's \
                      /proc/pressure/memory. Its unit shows it no /proc but \
                      its processes (ProcSubset=pid), so systemd opens that \
                      one file for it once a level and hands the descriptors \
                      by their names (OpenFile=), and the portal arms a \
                      trigger on each. A level's descriptor was not had or \
                      its trigger could not be armed, for the reason the \
                      entry says, and the warning of that level is not \
                      given while the portal runs; or the unit handed a \
                      descriptor the portal does not take, which it closed.",
        remedy: "Where the entry says no descriptor was handed, or what the \
                 unit handed could not be taken, the portal runs without its \
                 unit's OpenFile= lines: start it by its unit, which names \
                 /proc/pressure/memory once a level. Where every level says \
                 no descriptor though the portal ran by its unit, the kernel \
                 keeps no pressure stall information: use one built with \
                 CONFIG_PSI and not booted with psi=0. Where the entry names \
                 a descriptor that is not of /proc, that names no level, \
                 that came twice, or one the kernel refused to be written \
                 (EBADF), the unit's OpenFile= lines are not atomos's: \
                 restore its unit. Where the kernel refused the trigger \
                 itself, the entry says its answer: a kernel before Linux \
                 6.5 refuses one whose file a process without \
                 CAP_SYS_RESOURCE opened, which the system's manager is not.",
        finding: None,
    };

    /// The power service's state could not be followed.
    PORTAL_POWER_UNFOLLOWED = {
        id: "portal-power-unfollowed",
        message_id: 0xfcd3_84da_6874_423a_b068_b981_6593_a95b,
        kind: Operational,
        category: Reliability,
        title: "The portal does not follow the machine's power profile",
        explanation: "The portal tells programs whether the machine saves \
                      power from the state atomos's power service says, \
                      which it subscribes to. The subscription could not be \
                      made, or ended, for the reason the entry says, and the \
                      portal tells programs that power is not saved. A \
                      subscription the service had answered is made again at \
                      once; one that could not be made, or that ended before \
                      the service's first answer, is not, until the portal \
                      starts again.",
        remedy: "Read the power service's entries: atomos-power.socket \
                 starts it when the portal connects, and fails past its \
                 start limit.",
        finding: None,
    };
}

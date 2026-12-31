// SPDX-License-Identifier: Apache-2.0

//! The messages every app of the atomos Desktop says alike, through
//! atomos-desktop-kit or of its own, where one kind of failure is the same
//! in each: its translations, its locale's conventions, its resources, its
//! settings, its search provider, the actions other apps offer on its
//! files, the toolkit's start, its work on a worker thread and its page of
//! the manual -- and so does the alarm service, which speaks to the Clocks'
//! person in their language and reads the clocks' zone on a worker, as an
//! app does. The entry's `SYSLOG_IDENTIFIER` names the program; what only
//! one program says is a message of that program's own.

use std::time::Duration;

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// GTK and libadwaita could not start, and the program ended before it
    /// showed anything.
    APP_TOOLKIT_NOT_STARTED = {
        id: "app-toolkit-not-started",
        message_id: 0xf41f_70dc_78ce_4974_befd_c506_2a11_e5a9,
        kind: Operational,
        category: Reliability,
        title: "A program of the desktop could not start GTK and ended",
        explanation: "A program of the atomos Desktop draws with GTK and \
                      libadwaita, which could not start: most often no \
                      display server was reachable -- no WAYLAND_DISPLAY, or \
                      a compositor that has gone. The program ended before it \
                      showed anything, with the status a software fault \
                      ends with. The entry says what GTK answered.",
        remedy: "Where the program was started outside a session, start it \
                 in one. Within the session, read the compositor's entries \
                 just before this one: where it ended, the session starts \
                 it again, and the program with it.",
        finding: None,
    };

    /// An app's messages could not be bound to its translations, and stay
    /// in English.
    APP_TRANSLATIONS_NOT_BOUND = {
        id: "app-translations-not-bound",
        message_id: 0x01e2_e695_3b2f_47d1_b40a_b9a3_fcd1_b821,
        kind: Operational,
        category: Reliability,
        title: "An app's translations could not be bound, so it speaks English",
        explanation: "An app, or a service of the desktop that speaks to its \
                      person -- the alarms --, binds its messages to the \
                      catalogues of its translations as it starts, from the \
                      directory the image lays them in. The C library refused \
                      the binding, for want of memory, or was handed a domain \
                      or a directory it cannot take -- the entry says which \
                      -- and the program shows every message in English, \
                      whatever the person's language. Nothing else is lost.",
        remedy: "Where the C library was short of memory, see what holds \
                 the machine's memory, and start the program again. The \
                 domain and the directory are the program's own: a refusal \
                 of either is a defect of atomos -- report the entry.",
        finding: None,
    };

    /// The locale's conventions could not be read, and the app writes
    /// numbers and dates as the C locale does.
    APP_CONVENTIONS_NOT_READ = {
        id: "app-conventions-not-read",
        message_id: 0x9b92_2b20_02d7_47f1_80e5_8270_999e_0bdc,
        kind: Operational,
        category: Reliability,
        title: "An app writes numbers and dates as the C locale does",
        explanation: "An app reads once, at its first number or date, how \
                      the locale its environment names writes them -- the \
                      decimal mark, the grouping, the first day of the \
                      week. The C library has no such locale, or could not \
                      read it, for the reason the entry says, and GTK runs \
                      the app in the C locale: the app writes numbers and \
                      dates as the C locale does, consistently with the rest \
                      of its window. Nothing else is lost.",
        remedy: "Where the locale is the person's choice, check that the \
                 image carries it (`locale -a`); a locale the image ships \
                 and the C library cannot read is a defect of atomos -- \
                 report the entry.",
        finding: None,
    };

    /// An app's own resources -- its icons, its sounds, its data -- could
    /// not be registered, and it goes on without them.
    APP_RESOURCES_NOT_REGISTERED = {
        id: "app-resources-not-registered",
        message_id: 0xe415_8f1e_252a_4bf2_9042_9890_5515_4104,
        kind: Operational,
        category: Reliability,
        title: "An app's resources could not be registered",
        explanation: "An app carries its own icons, and some their sounds or \
                      data -- the Text Editor its languages' definitions and \
                      its printing scheme --, as a resource bundle built into \
                      the program, which it registers with GIO as it starts. \
                      The bundle was refused, for the reason the entry says, \
                      and the app goes on without it: its own icons are not \
                      shown, its sounds -- an alarm's bell -- are silent, and \
                      what its data serves is plain.",
        remedy: "The bundle is part of the program, so this is a defect of \
                 atomos or a damaged image: update the image, and report the \
                 entry where it stays.",
        finding: None,
    };

    /// A setting an app changed for its person could not be written, and
    /// is lost when the app ends.
    APP_SETTING_NOT_WRITTEN = {
        id: "app-setting-not-written",
        message_id: 0x6d01_f955_dd67_4977_b6b2_d7b3_ec29_3f3a,
        kind: Operational,
        category: Reliability,
        title: "A setting of an app could not be written",
        explanation: "An app keeps what its person chose -- a view, a \
                      format, a device -- in the session's settings \
                      (GSettings, dconf). One could not be written, for the \
                      reason the entry says: the change holds while the app \
                      runs, and is gone at its next start. A setting the \
                      schema does not know, or a value it does not allow, is \
                      a defect of the app; a settings store that cannot be \
                      written is the session's.",
        remedy: "See whether the person's dconf database \
                 (~/.config/dconf/user) can be written and the disk has \
                 room; then choose the setting again. Where the entry names \
                 a key or a value the schema refuses, report it as a defect \
                 of atomos.",
        finding: None,
    };

    /// An app could not serve its search provider, and the shell's search
    /// finds nothing of it.
    APP_SEARCH_PROVIDER_NOT_SERVED = {
        id: "app-search-provider-not-served",
        message_id: 0x887a_23b4_c9e4_4da5_82d1_a7e2_815b_3d68,
        kind: Operational,
        category: Reliability,
        title: "An app's search provider could not be served",
        explanation: "An app that offers results to the shell's search \
                      serves the interface de.ts13.atomos.DesktopShell.SearchProvider1 on \
                      the session bus. It could not be registered there, for \
                      the reason the entry says, and the shell's search shows \
                      nothing of this app until it starts again; the app \
                      itself works.",
        remedy: "Start the app again. Where the entry says the object is \
                 already served, another instance of the app holds it: end \
                 that one first.",
        finding: None,
    };

    /// An app's declaration of actions on files, or one of its actions, is
    /// not offered.
    APP_FILE_ACTION_NOT_OFFERED = {
        id: "app-file-action-not-offered",
        message_id: 0x75c7_2d3f_246c_454e_95fa_a408_dba7_39b1,
        kind: Operational,
        category: Reliability,
        title: "An app's action on files is not offered",
        explanation: "An app may declare actions on files in its desktop \
                      entry (Implements=, decision 0329), which Files offers \
                      in its context menus and the Text Editor in its main \
                      menu, and runs by activating the app on D-Bus. The \
                      action the entry names, or every action of the app it \
                      names, is not offered, for the reason the entry says: \
                      the app's entry could not be read, its declaration does \
                      not read as actions, the app is not \
                      DBusActivatable=true, or the action bears the name of \
                      an item of the menu or of another app's action, which \
                      no two items of a menu may share. Every other action is \
                      offered.",
        remedy: "Nothing, for the person. The declaration is the app's: an \
                 app the image lays is a defect of atomos to report with the \
                 entry; another app's, its maker's.",
        finding: None,
    };

    /// An app's action on files the person chose did not run.
    APP_FILE_ACTION_NOT_RUN = {
        id: "app-file-action-not-run",
        message_id: 0x9339_1f9c_0f8a_4b25_a995_5486_bc04_64b8,
        kind: Operational,
        category: Reliability,
        title: "An app's action on files did not run",
        explanation: "The person chose another app's action on files -- in a \
                      context menu of Files, or on the file the Text Editor \
                      shows -- and the app could not be asked to run it, for \
                      the reason the entry says: the files may not be used as \
                      the action declares, the app could not be activated on \
                      the session bus, or it refused the call. Nothing was \
                      done to the files, and a toast said so.",
        remedy: "Where a file may not be read or written, see to its \
                 permissions, and choose the action again. Where it keeps \
                 failing, start the app by itself and read its entries: it \
                 may not start.",
        finding: None,
    };

    /// Work an app ran on a worker thread panicked: what it was to bring
    /// is not shown.
    APP_WORK_PANICKED = {
        id: "app-work-panicked",
        message_id: 0x27bd_d1a1_d71c_4bb4_9142_6dfb_59a9_9894,
        kind: Operational,
        category: Reliability,
        title: "An app's work on a worker thread panicked",
        explanation: "An app runs its long work -- a search, a listing, a \
                      decoding -- on a worker thread, so that its window \
                      answers meanwhile. That work panicked -- the entry \
                      says what the work was or the panic's own text, as \
                      the program knows it -- and ended without its result: \
                      what it was to show is missing or incomplete, and the \
                      app goes on. A panic is a defect of atomos, never a \
                      state of the machine.",
        remedy: "Report the entry, with what the app was asked to do, as a \
                 defect of atomos; doing it again may meet the same panic.",
        finding: None,
    };

    /// The page of the manual an app's Help opens could not be opened.
    APP_HELP_NOT_SHOWN = {
        id: "app-help-not-shown",
        message_id: 0x189e_684c_ea98_4612_9709_2c91_8629_ef70,
        kind: Operational,
        category: Reliability,
        title: "An app's page of the manual could not be opened",
        explanation: "An app's Help opens its page of the atomos Manual, \
                      which a desktop's image lays as HTML, in the default \
                      browser. The page is not on the machine, or nothing \
                      could show it -- the entry says which -- and the app \
                      said so in a toast.",
        remedy: "Where the page is missing, the image lacks the manual: \
                 update it. Where it could not be opened, see that a \
                 browser is installed for HTML.",
        finding: None,
    };

    /// A key's action could not be read as an action's name, and the
    /// command search leaves it out.
    APP_COMMAND_LEFT_OUT = {
        id: "app-command-left-out",
        message_id: 0xa2b9_658b_fcfe_41e6_b40d_ed1f_781b_257d,
        kind: Operational,
        category: Reliability,
        title: "A key's action was left out of an app's command search",
        explanation: "An app's command search lists the actions its keys \
                      run, each by its detailed name. One key names an \
                      action that does not read as one -- the entry says \
                      why --, so its command is not offered, and the key \
                      runs nothing either. Every other command is offered.",
        remedy: "The key table is the app's own: this is a defect of \
                 atomos, which the desktop kit's conformance test refuses. \
                 Report the entry.",
        finding: None,
    };

    /// A command the person chose in an app's command search could not be
    /// run.
    APP_COMMAND_NOT_RUN = {
        id: "app-command-not-run",
        message_id: 0x9f22_9f46_6749_4a07_bf2b_73bd_ae07_f356,
        kind: Operational,
        category: Reliability,
        title: "A command chosen in an app's command search could not be run",
        explanation: "The person chose a command in an app's command \
                      search, and the action it names could not be activated \
                      from the window the search was opened over -- the \
                      entry says what GTK answered. Nothing was run, and the \
                      search closed.",
        remedy: "Run the command from its menu or by its key. Where that \
                 runs it, the search named it wrongly: report the entry.",
        finding: None,
    };

    /// An app's watchdog of its main loop could not be started, and its
    /// hangs go unsaid from inside.
    APP_WATCHDOG_NOT_STARTED = {
        id: "app-watchdog-not-started",
        message_id: 0x76ad_aefc_98f5_aa38_5957_d636_b463_41ae,
        kind: Operational,
        category: Reliability,
        title: "An app's watchdog of its main loop could not be started",
        explanation: "An app of atomos's own starts a thread that watches its \
                      main loop, which says main-loop-did-not-answer where the \
                      loop stands still for a quarter of a second. The thread \
                      could not be started -- the entry says why, most often \
                      a limit of threads or of memory -- and the app runs on \
                      without it: its hangs are said from outside alone, by \
                      the compositor's app-did-not-answer.",
        remedy: "Read why the thread could not be started. Where it is a \
                 limit of the person's session, the app's other entries and \
                 the session's say which; start the app again once it is \
                 lifted.",
        finding: None,
    };

    /// A secret could not be copied or cut to the clipboard marked as one,
    /// and nothing was copied.
    APP_SECRET_NOT_COPIED = {
        id: "app-secret-not-copied",
        message_id: 0x5ef5_2fa5_3a90_a3f3_d5c5_fbb5_f313_2013,
        kind: Operational,
        category: Reliability,
        title: "A secret could not be copied to the clipboard",
        explanation: "The person copied or cut text from a field that holds a \
                      secret, a password or a key, and the clipboard did not \
                      take it with the mark that keeps it out of the \
                      clipboard's history. Nothing was copied: an unmarked \
                      copy would be kept. The entry says what GTK answered; it \
                      holds no part of the text.",
        remedy: "Copy it again. Where it fails again, the compositor's \
                 entries of the same time say whether the clipboard was \
                 reachable.",
        finding: None,
    };

    /// An app of atomos's own noticed, from a thread of its own, that its main
    /// loop did not answer for [`UNANSWERED`] or longer (roadmap M7.81; the
    /// desktop's rulebook, R16.5): what [`APP_DID_NOT_ANSWER`](super::compositor::APP_DID_NOT_ANSWER) says from
    /// outside, said from inside with the work the loop was doing and where its
    /// main thread waited. One hang can so leave one entry of each. Under
    /// [`UNANSWERED_LONG`] it is a notice, from there on a warning.
    MAIN_LOOP_DID_NOT_ANSWER = {
        id: "main-loop-did-not-answer",
        message_id: 0x6370_7693_87b7_404b_baf1_320d_fa1c_802e,
        kind: Operational,
        category: Reliability,
        title: "An application's main loop did not answer for a quarter of a second or longer",
        explanation: "An application of atomos's own noticed that its main loop \
                      stood still for 250 ms or longer, from 250 ms on a hang a \
                      person sees: what the compositor says of it from outside \
                      as app-did-not-answer, said from inside, with where. \
                      ATOMOS_HANDLER names the work the loop was doing (key, \
                      button, scroll, touch, frame, worker-report, timer, task \
                      or flush), \
                      ATOMOS_SYSTEM_CALL the system call its main thread waited \
                      in (none where it was computing), ATOMOS_WAIT_CHANNEL the \
                      kernel's function it slept in, and ATOMOS_FILE_KIND and \
                      ATOMOS_FILE_SYSTEM the kind of the file the call was made \
                      on and its file system -- never its path or name. \
                      ATOMOS_APP_ID names the application, ATOMOS_UNANSWERED_MS \
                      how long its loop stood, and ATOMOS_ANSWERED whether it \
                      went on at last (yes) or the entry was said before it did \
                      (no): an entry as the quarter second passes and another as \
                      it goes on. One hang the compositor also saw leaves an \
                      entry of each, of the same unit at overlapping times: one \
                      hang. No entry holds a window's title or contents, a \
                      file's path or name, or what was typed.",
        remedy: "Read what the main loop was doing: a system call on a file is \
                 work it should hand to a worker thread (the desktop's \
                 rulebook, R12.4); a futex is a lock another thread held; none \
                 is a long computation. Report it to the application's \
                 maintainers with the entry.",
        finding: None,
    };
}

/// How long an application may not answer before [`APP_DID_NOT_ANSWER`](super::compositor::APP_DID_NOT_ANSWER)
/// and [`MAIN_LOOP_DID_NOT_ANSWER`] are said of it: 250 ms, from which on a
/// person sees it hang.
pub const UNANSWERED: Duration = Duration::from_millis(250);

/// How long an application may not answer before either message of it is
/// a warning rather than a notice: a second.
pub const UNANSWERED_LONG: Duration = Duration::from_secs(1);

/// The application an entry is about, by its application identifier.
pub const APP_ID: FieldName = FieldName::new("ATOMOS_APP_ID");

/// How long, in milliseconds, an application did not answer.
pub const UNANSWERED_MS: FieldName = FieldName::new("ATOMOS_UNANSWERED_MS");

/// Whether the application answered at last: `yes`, or `no` where the entry
/// is said before it did.
pub const ANSWERED: FieldName = FieldName::new("ATOMOS_ANSWERED");

/// What the compositor asked an application's answer for while it waited
/// for it: `press`, `scroll`, `configure`, `close` and `show`, those asked
/// for, in that order.
pub const AWAITED: FieldName = FieldName::new("ATOMOS_AWAITED");

/// Whether a window of the application was shown while the compositor
/// waited: `yes` or `no`.
pub const VISIBLE: FieldName = FieldName::new("ATOMOS_VISIBLE");

/// The work an app's main loop was doing as it did not answer.
pub const HANDLER: FieldName = FieldName::new("ATOMOS_HANDLER");

/// The system call an app's main thread waited in, by its name; `none`
/// where it was computing.
pub const SYSTEM_CALL: FieldName = FieldName::new("ATOMOS_SYSTEM_CALL");

/// The kernel's function an app's main thread slept in, as `proc(5)`'s
/// `wchan` names it.
pub const WAIT_CHANNEL: FieldName = FieldName::new("ATOMOS_WAIT_CHANNEL");

/// The kind of the file the system call an app's main thread waited in was
/// made on: `regular file`, `directory`, `pipe`, `socket`, `character
/// device`, `block device`, or the kernel's name of an anonymous inode --
/// never the file's path or name.
pub const FILE_KIND: FieldName = FieldName::new("ATOMOS_FILE_KIND");

/// The type of the file system that holds that file, as `proc(5)`'s
/// `mountinfo` names it; absent where it is on no mount: a pipe, a socket.
pub const FILE_SYSTEM: FieldName = FieldName::new("ATOMOS_FILE_SYSTEM");

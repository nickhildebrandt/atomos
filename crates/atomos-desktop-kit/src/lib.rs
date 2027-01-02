// SPDX-License-Identifier: Apache-2.0

//! What every app of the atomos Desktop is built on, so that each is built
//! the one way ([the desktop's rulebook](../../../docs/desktop/rules.md)):
//!
//! - [`accessible`]: what GTK leaves a screen reader without, such as a
//!   menu button's inner toggle's name;
//! - [`program`]: what an app is -- its identifier, name, translation
//!   domain, stylesheet, licence, origin, manual page, preferences and
//!   keys -- and the `adw::Application` made of it: its messages bound,
//!   `--version`, its settings opened as it is launched and handed to every
//!   start it serves, and the actions every app has (`app.quit`,
//!   `app.about`, `app.shortcuts`, `app.commands`, `app.help`,
//!   `app.preferences`, `window.close`) with their keys;
//! - [`label`]: a command's label -- a button's, a menu's entry's, a
//!   dialog's response's, a shortcut's name -- which never ends in an
//!   ellipsis;
//! - [`menu`]: the primary menu's standard group, added to every window,
//!   and the one context menu, held where GTK sizes it to its content;
//! - [`commands`]: the command search: every command a window offers --
//!   its header bars' menus, its key table's actions and its header bars'
//!   buttons -- found by typing
//!   and run from where its key would be;
//! - [`help`]: the app's page of the manual installed on the machine,
//!   opened in the default browser;
//! - [`file_manager`]: Show in Files -- a folder, or an item in its
//!   folder, shown in the app that opens folders, the one way every app
//!   shows one;
//! - [`about`]: the about dialog: atomos and its developer, the version and
//!   commit the program was built from, the upstream project it ports, the
//!   libraries it links and every licence readable offline;
//! - [`shortcuts`]: the rows every app has, the app's key table after
//!   them, and the keyboard shortcuts dialog, which libadwaita 1.7 does not
//!   have and GTK 4.18 deprecated;
//! - [`tabs`]: the tabs a window closed, kept to open again, by one
//!   policy and bound for every tabbed app;
//! - [`numbers`]: the locale's radix and digit group separator, as the C
//!   library holds them, and the notation every quantity of an app is
//!   written in (CONTRIBUTING §5d rule 55);
//! - [`calendar`]: the day the locale's weeks start on;
//! - [`translation`]: the app's messages, looked up in its own domain by the
//!   C library, as GtkBuilder looks up an interface definition's;
//! - [`settings`]: the app's GSettings, opened without GLib's abort where a
//!   schema is missing, and a key shown as a window's stateful action;
//! - [`operations`]: the work an app runs that can outlast a second, and
//!   the one indicator every window shows it in, with its progress and a
//!   Cancel each, the dock's progress under the app's icon, and the
//!   question a window's closing asks while work that writes runs;
//! - [`inhibit`]: the session's end, the machine's sleep and the screen's
//!   blanking held off while work writes, a medium plays or a document is
//!   unsaved, through the session;
//! - [`sidebar`]: a window's sidebar, in libadwaita 1.9's `AdwSidebar`
//!   shape, drawn of libadwaita 1.7's widgets;
//! - [`location`]: an app of locations' path bar, which becomes its search,
//!   and its view options;
//! - [`utility_pane`]: the pane beside a window's content that works on it
//!   -- a history, a folder, a document's properties -- beside the content,
//!   over it, or a bottom sheet, as the window's width asks;
//! - [`choice_row`]: the row that offers choices and explains each by
//!   its effect, its sentence and facts beside its label;
//! - [`empty_state`]: the one empty state of every view -- an icon, what
//!   is not there and the button that adds the first;
//! - [`colour`]: the colour a person may give an item they name, from
//!   libadwaita's accent palette, with its contrast held in both styles;
//! - [`motion`]: the one motion of the desktop -- a view's content
//!   crossfaded, a popover's steps slid, a control's face changed at once,
//!   new data faded in, what goes faded out, a thing moved, a state
//!   pulsed, a header flashed -- at one duration, on `atomos_motion`'s two
//!   curves;
//! - [`clipboard`]: what an app copies as a secret, marked as one, and a
//!   password entry's copy and cut, which mark what they copy;
//! - [`order`]: a list's sorter of names, in the desktop's one order of
//!   names;
//! - [`search`]: a search entry's search and its Enter, in one order:
//!   Enter acts on what is typed, though GTK says the text changed later;
//! - [`pointer`](mod@pointer): the pointer's motion as a person makes it:
//!   no motion GTK makes up after a layout reaches a window's widgets, so
//!   that a value changing under a resting pointer shows no scrollbar;
//! - [`toast`]: a toast in the window's own overlay;
//! - [`worker`]: work on a worker thread that tells the main thread as it
//!   goes, which holds no GObject of the app's, strong or weak;
//! - [`journal`]: a line for the journal, as every atomos program says one;
//! - [`credentials`]: who sent a message on the bus, as the bus says --
//!   the user and a pidfd of the process --, asked through GDBus;
//! - [`watchdog`]: the watchdog of the app's main loop, which says what the
//!   loop was doing where it did not answer for a quarter of a second;
//! - [`installed`]: the table of the applications installed, read from
//!   the process's data directories and again as they change, and an
//!   entry's icon as GTK shows it;
//! - [`media`]: the media types of the shared MIME database's caches in
//!   the process's data directories, read by atomos-mime, and whether one
//!   type is another, as an app's actions on files are offered by it;
//! - [`carried`]: atomos-dbus's messages -- an interface described once,
//!   its calls, answers and signals -- carried by GDBus on the app's
//!   connection until the app leaves GLib's loop (decision 0393).
//!
//! What they carry out is the rulebook's §23, "Interaction patterns".
//!
//! The kit is atomos's own work and derives from no GNOME code, so it is
//! Apache-2.0 while the apps that port GNOME are GPL-3.0-or-later (decision
//! 0103); of this project it depends on `atomos-version`,
//! `atomos-journal`, `atomos-error`, `atomos-matching`, whose order of
//! names its sorter is, `atomos-arguments`, the one reader of command
//! lines, whose tree of each app [`program::Program`] names,
//! `atomos-gettext`, whose [`Message`] names every message of the desktop,
//! `atomos-textdomain`, the motion's and the label colours' models,
//! `atomos-dbus`, whose answer of who a sender is [`credentials`] reads
//! into the same type, `atomos-syscall` (the main thread's ID, which the
//! watchdog reads it in `/proc` by), `atomos-monotonic`, the clock it
//! reckons a wait's age on, `atomos-watchdog`, the one watchdog of a main
//! loop, which [`watchdog`] marks through GTK's hooks, and `atomos-mime`,
//! the one reader of the shared MIME database's cache, whose types
//! [`media`] answers by.
//!
//! [`Message`]: atomos_gettext::Message

#![forbid(unsafe_code)]

pub mod about;
pub mod accessible;
pub mod calendar;
pub mod carried;
pub mod choice_row;
pub mod clipboard;
pub mod colour;
pub mod commands;
pub mod credentials;
pub mod empty_state;
pub mod file_manager;
pub mod help;
pub mod inhibit;
pub mod installed;
pub mod journal;
pub mod label;
pub mod location;
pub mod media;
pub mod menu;
pub mod motion;
pub mod numbers;
pub mod operations;
pub mod order;
pub mod pointer;
pub mod program;
pub mod search;
pub mod settings;
pub mod shortcuts;
pub mod sidebar;
pub mod tabs;
pub mod toast;
pub mod translation;
pub mod utility_pane;
pub mod watchdog;
pub mod worker;

mod application;
mod conventions;
mod followed;
mod widgets;

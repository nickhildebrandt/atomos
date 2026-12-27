// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-system-settings, the Settings app of the atomos
//! Desktop: its window, the services its pages show and change, XKB's list
//! of keyboard layouts and the person's picture. What it says as every app
//! does -- its translations, its icons, the panel it keeps as shown last --
//! is [`super::desktop`]'s.

use super::Message;
use super::declaration::messages;

messages! {
    /// Settings could not show its window: a schema it needs is not
    /// installed.
    SYSTEM_SETTINGS_NOT_SHOWN = Message {
        id: 0xe610_5667_3d49_4fb0_accd_5541_f4d1_24ba,
        name: "system-settings-not-shown",
        subject: "Settings could not show its window",
        explanation: "Settings was asked to show its window -- by its \
                      launcher, the dock or another app -- and makes it from \
                      the session's settings (GSettings): the schema the \
                      entry names is not installed, so no window was opened.",
        remedy: "The image lays the schemas with the app, so the image is \
                 damaged or incomplete: update it, or install it again.",
        finding: None,
    };

    /// A service a page of Settings shows could not be reached.
    SYSTEM_SETTINGS_SERVICE_NOT_REACHED = Message {
        id: 0x814d_3211_97ee_47e2_af1b_4a55_dcf6_cdd8,
        name: "system-settings-service-not-reached",
        subject: "A service a page of Settings shows could not be reached",
        explanation: "Each page of Settings shows and changes what a \
                      service holds: the network manager, Bluetooth, the \
                      power service, the sound server, timedated, localed, \
                      AccountsService. The one the entry names could not be \
                      followed, asked or read again, for the reason it says: \
                      it refuses the person's account, or does not answer. \
                      The page says the service cannot be reached, or shows \
                      what it held before, and follows the service again as \
                      it comes back.",
        remedy: "Where the service refuses the account, nothing: the \
                 setting is not the person's to change. Otherwise see \
                 whether the service the entry names runs, and read its \
                 entries.",
        finding: None,
    };

    /// XKB's list of keyboard layouts could not be read.
    SYSTEM_SETTINGS_LAYOUTS_NOT_READ = Message {
        id: 0xa88b_1ab9_2d69_47e7_845a_9837_db66_7b5e,
        name: "system-settings-layouts-not-read",
        subject: "XKB's list of keyboard layouts could not be read",
        explanation: "The Keyboard page names the layouts and their variants \
                      by XKB's list, /usr/share/X11/xkb/rules/evdev.lst, which \
                      xkb-data installs. It could not be read, or does not \
                      read as such a list, for the reason the entry says: the \
                      page shows each layout by its code alone, not by its \
                      name.",
        remedy: "The image lays the list with xkb-data, so the image is \
                 damaged: update it, or install it again.",
        finding: None,
    };

    /// The person's picture could not be read.
    SYSTEM_SETTINGS_PICTURE_NOT_READ = Message {
        id: 0x9939_aff9_b315_4207_8e34_385f_f73f_57d6,
        name: "system-settings-picture-not-read",
        subject: "The person's picture could not be read",
        explanation: "The Users page shows the picture AccountsService names \
                      for the person. The file could not be opened or read, \
                      is no regular file, is too large, is neither a PNG nor \
                      a JPEG, or could not be decoded -- the entry says which, \
                      with the cause -- and the page shows the person's \
                      initials instead.",
        remedy: "Choose the picture again, as a PNG or a JPEG of a \
                 reasonable size.",
        finding: None,
    };

    /// A change the person made was refused.
    SYSTEM_SETTINGS_CHANGE_REFUSED = Message {
        id: 0x5257_725e_147d_48e6_afd8_9df2_3b1a_a4c4,
        name: "system-settings-change-refused",
        subject: "A change made in Settings was refused",
        explanation: "The person changed a setting on a page of Settings, \
                      and the service that holds it refused the change or \
                      did not answer, for the reason the entry says: the \
                      setting keeps its value, and Settings said so in a \
                      toast.",
        remedy: "Where the service says the person may not, nothing: the \
                 setting is not theirs to change. Otherwise make the change \
                 again, and read the entries of the service the entry \
                 names.",
        finding: None,
    };

    /// A page was asked for by a name Settings has no page of.
    SYSTEM_SETTINGS_PANEL_UNKNOWN = Message {
        id: 0xa473_bef0_34a9_4558_9182_eb94_c142_a6b4,
        name: "system-settings-panel-unknown",
        subject: "A page of Settings was asked for that it has not",
        explanation: "The shell's search asked Settings to show a page by a name Settings has \
                      no page of, and Settings shows its window as it was. The entry says the \
                      name.",
        remedy: "Nothing, where an older search result was activated. Where it repeats, the \
                 shell's and Settings' builds disagree: install the image again.",
        finding: None,
    };
}

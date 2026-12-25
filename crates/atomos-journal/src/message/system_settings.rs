// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-system-settings, the Settings app of the atomos
//! Desktop: its window, the services its pages show and change, XKB's list
//! of keyboard layouts and the person's picture. What it says as every app
//! does -- its translations, its icons, the panel it keeps as shown last --
//! is [`super::desktop`]'s.

use super::declaration::messages;

messages! {
    /// Settings could not show its window: a schema it needs is not
    /// installed.
    SYSTEM_SETTINGS_NOT_SHOWN = {
        id: "system-settings-not-shown",
        message_id: 0xe610_5667_3d49_4fb0_accd_5541_f4d1_24ba,
        kind: Operational,
        category: Reliability,
        title: "Settings could not show its window",
        explanation: "Settings was asked to show its window -- by its \
                      launcher, the dock or another app -- and makes it from \
                      the session's settings (GSettings): the schema the \
                      entry names is not installed, so no window was opened.",
        remedy: "The image lays the schemas with the app, so the image is \
                 damaged or incomplete: update it, or install it again.",
        finding: None,
    };

    /// A service a page of Settings shows could not be reached.
    SYSTEM_SETTINGS_SERVICE_NOT_REACHED = {
        id: "system-settings-service-not-reached",
        message_id: 0x814d_3211_97ee_47e2_af1b_4a55_dcf6_cdd8,
        kind: Operational,
        category: Reliability,
        title: "A service a page of Settings shows could not be reached",
        explanation: "Each page of Settings shows and changes what a \
                      service holds: the network manager, Bluetooth, the \
                      power service, the sound server, the time service, \
                      localed, AccountsService. The one the entry names could not be \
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
    SYSTEM_SETTINGS_LAYOUTS_NOT_READ = {
        id: "system-settings-layouts-not-read",
        message_id: 0xa88b_1ab9_2d69_47e7_845a_9837_db66_7b5e,
        kind: Operational,
        category: Reliability,
        title: "XKB's list of keyboard layouts could not be read",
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
    SYSTEM_SETTINGS_PICTURE_NOT_READ = {
        id: "system-settings-picture-not-read",
        message_id: 0x9939_aff9_b315_4207_8e34_385f_f73f_57d6,
        kind: Operational,
        category: Reliability,
        title: "The person's picture could not be read",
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
    SYSTEM_SETTINGS_CHANGE_REFUSED = {
        id: "system-settings-change-refused",
        message_id: 0x5257_725e_147d_48e6_afd8_9df2_3b1a_a4c4,
        kind: Operational,
        category: Reliability,
        title: "A change made in Settings was refused",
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

    /// The level of a sound device Settings shows could not be followed.
    SYSTEM_SETTINGS_LEVEL_NOT_FOLLOWED = {
        id: "system-settings-level-not-followed",
        message_id: 0x2e84_e05a_37cb_4a4f_af34_c311_71cd_193e,
        kind: Operational,
        category: Reliability,
        title: "Settings could not follow a sound device's level",
        explanation: "The sound page shows the level of the output and \
                      the input it shows, each by a stream of its own from \
                      the sound server. The stream could not be opened or \
                      read, for the reason the entry says: the page shows \
                      the device without its meter.",
        remedy: "See whether the sound server runs and read its entries; \
                 open the page again once it does.",
        finding: None,
    };

    /// The level of a sound device Settings shows is followed, or rose
    /// above silence for the first time.
    SYSTEM_SETTINGS_LEVEL_FOLLOWED = {
        id: "system-settings-level-followed",
        message_id: 0xccd3_397b_e088_4ee8_8343_acf3_5a63_74d7,
        kind: Information,
        category: Build,
        title: "Settings follows a sound device's level",
        explanation: "The sound page's meter of the output or the input \
                      it shows has its stream, or the level it reads rose \
                      above silence for the first time; the entry says \
                      which. A test of the desktop reads it.",
        remedy: "Nothing: the entry records what the page shows.",
        finding: None,
    };

    /// The speaker test's sound could not be played.
    SYSTEM_SETTINGS_SPEAKER_TEST_NOT_PLAYED = {
        id: "system-settings-speaker-test-not-played",
        message_id: 0x9ba4_19ef_2017_4592_9c5e_d626_3d96_4c15,
        kind: Operational,
        category: Reliability,
        title: "The speaker test's sound could not be played",
        explanation: "The sound page plays a sound through the speaker \
                      the person pressed. Its stream could not be opened, \
                      or the sound server did not say it played, for the \
                      reason the entry says: the person heard nothing, or \
                      not all of it.",
        remedy: "See whether the sound server runs and the output is the \
                 one meant; then press the speaker again.",
        finding: None,
    };

    /// The speaker test's sound played.
    SYSTEM_SETTINGS_SPEAKER_TEST_PLAYED = {
        id: "system-settings-speaker-test-played",
        message_id: 0x8fc9_6438_14a9_43dc_988e_ad95_2723_3db6,
        kind: Information,
        category: Build,
        title: "The speaker test's sound played",
        explanation: "The sound server said the sound of the speaker test \
                      the person pressed played to its end. A test of the \
                      desktop reads it.",
        remedy: "Nothing: the entry records what the page did.",
        finding: None,
    };

    /// A page was asked for by a name Settings has no page of.
    SYSTEM_SETTINGS_PANEL_UNKNOWN = {
        id: "system-settings-panel-unknown",
        message_id: 0xa473_bef0_34a9_4558_9182_eb94_c142_a6b4,
        kind: Operational,
        category: Reliability,
        title: "A page of Settings was asked for that it has not",
        explanation: "The shell's search asked Settings to show a page by a name Settings has \
                      no page of, and Settings shows its window as it was. The entry says the \
                      name.",
        remedy: "Nothing, where an older search result was activated. Where it repeats, the \
                 shell's and Settings' builds disagree: install the image again.",
        finding: None,
    };
}

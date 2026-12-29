// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-preferences, the library every program of atomos
//! keeps a person's preferences with (decision 0398): one file of the
//! person's values a program, `~/.config/<program>/preferences`. Each
//! entry names the program and the setting, never a value: a value may be
//! a document's name, a path or a person's name (the coordinator's condition (b) of 2026-12-26).

use super::declaration::messages;

messages! {
    /// An entry of a person's preferences was left out of use.
    PREFERENCE_NOT_UNDERSTOOD = {
        id: "preference-not-understood",
        message_id: 0xa5aa_3ac9_84f3_c39c_15c8_3f62_248f_389c,
        kind: Operational,
        category: Reliability,
        title: "A setting of the person's preferences is not used",
        explanation: "A program read the person's preferences file and \
                      found an entry it does not understand, for the reason \
                      the entry says: a setting it does not have -- one a \
                      newer version of the program wrote, or one an older \
                      version had --, a value of another type, or one \
                      outside the setting's bounds. The program uses the \
                      setting's preset or initial value in its place, keeps \
                      the entry in the file as it was, and says this once \
                      for each entry while it runs.",
        remedy: "Nothing, where another version of the program wrote it: \
                 that version reads it again. Otherwise set the setting \
                 again in the Settings, which replaces the entry.",
        finding: None,
    };

    /// A person's preferences file could not be read and was set aside.
    PREFERENCES_SET_ASIDE = {
        id: "preferences-set-aside",
        message_id: 0x4b4a_4305_b719_b6e7_4535_596f_2228_1abe,
        kind: Operational,
        category: Reliability,
        title: "The person's preferences of a program were set aside",
        explanation: "A program's preferences file was no file of \
                      preferences -- damaged, cut short, or a link or a pipe \
                      in its place --, so the program set it aside beside \
                      itself under the name the entry says, dated, and began \
                      anew: every setting is at its preset or initial value \
                      until the person sets it again. Nothing was written \
                      over the file set aside.",
        remedy: "Set the settings again, or, where the file set aside was \
                 the person's own and is whole, move it back to \
                 `preferences` while the program does not run.",
        finding: None,
    };

    /// A change of a person's preferences could not be written.
    PREFERENCES_NOT_WRITTEN = {
        id: "preferences-not-written",
        message_id: 0x4dfa_48b3_4189_2986_8681_c764_ea3e_dfd5,
        kind: Operational,
        category: Reliability,
        title: "A change of the person's preferences was not kept",
        explanation: "A program could not write the person's preferences \
                      file, for the reason the entry says -- the file system \
                      full, or the folder not writable. The file keeps what \
                      it held before; the program keeps the change while it \
                      runs, and writes it again with the next change.",
        remedy: "Free room on the file system of the person's home, then \
                 change the setting again.",
        finding: None,
    };

    /// A person's value is kept but not in force.
    PREFERENCE_NOT_IN_FORCE = {
        id: "preference-not-in-force",
        message_id: 0xf1f4_deb0_58f2_880f_9c3b_ddca_f7b0_8c75,
        kind: Operational,
        category: Reliability,
        title: "A person's setting is kept but not in force",
        explanation: "The person set a value of a setting that the project \
                      now locks, or that lies outside what the image offers \
                      -- an update narrowed the list, or the settings of \
                      another device brought it. The program uses the \
                      project's value, keeps the person's in the file, and \
                      uses it again once the lock goes or the image offers \
                      it.",
        remedy: "Nothing, or choose one of the values the image offers.",
        finding: None,
    };
}

// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-clipboard-history, the desktop's keeper of what
//! a program copied after the program closes: its start and end, each copy
//! it keeps or does not, and a paste it refuses -- never a copy's text.

use super::Message;
use super::declaration::messages;

messages! {
    /// The clipboard history could not start or go on.
    CLIPBOARD_HISTORY_NOT_SERVED = Message {
        id: 0x9404_acfa_90c0_407e_a965_2395_d71c_8500,
        name: "clipboard-history-not-served",
        subject: "The clipboard history stopped",
        explanation: "The clipboard history keeps what a program copied \
                      after the program closes, as a stand-in the compositor \
                      offers in its place. It could not start or could not \
                      go on, for the reason the entry says -- arguments it \
                      does not take, a process that stays dumpable, no \
                      connection to the compositor -- and ended: a copy of a \
                      program that closes is gone with it until the session \
                      starts the history again.",
        remedy: "Read the compositor's entries just before this one; where \
                 the history cannot connect, the session's compositor is not \
                 serving. Otherwise report the entry as a defect of atomos.",
        finding: None,
    };

    /// The clipboard history keeps what is copied after its program closes.
    CLIPBOARD_HISTORY_KEEPING = Message {
        id: 0x5e21_8cdc_bd9c_4f66_b945_6f63_04a9_d2fa,
        name: "clipboard-history-keeping",
        subject: "The clipboard history keeps what is copied",
        explanation: "The clipboard history has its connection to the \
                      compositor and keeps, from now on, what a program \
                      copied after the program closes.",
        remedy: "Nothing: the entry records the history's start.",
        finding: None,
    };

    /// A copy was read and its stand-in given.
    CLIPBOARD_HISTORY_COPY_GIVEN = Message {
        id: 0xd290_f2e8_def6_48ef_88d3_d27b_af89_df42,
        name: "clipboard-history-copy-given",
        subject: "A copy was read and its stand-in given",
        explanation: "A program copied text, and the clipboard history read \
                      it and gave the compositor its stand-in, to offer once \
                      the program closes. The entry says how long the copy \
                      is, never its text.",
        remedy: "Nothing: the entry records a copy kept.",
        finding: None,
    };

    /// A copy was not kept.
    CLIPBOARD_HISTORY_COPY_NOT_KEPT = Message {
        id: 0x13dc_9ebe_2d77_4d4e_8d5c_82b1_d194_7d65,
        name: "clipboard-history-copy-not-kept",
        subject: "A copy was not kept",
        explanation: "A program copied something the clipboard history does \
                      not keep, for the reason the entry says: of no kind of \
                      text it keeps, longer than it keeps, or not read \
                      whole. The copy is the program's alone and goes when \
                      it closes.",
        remedy: "Nothing: a copy of another kind or size is not the \
                 history's to keep.",
        finding: None,
    };

    /// A paste from the clipboard history was refused.
    CLIPBOARD_HISTORY_PASTE_REFUSED = Message {
        id: 0x4fd7_6226_c11b_4c75_8bc2_0b7c_a61f_13c8,
        name: "clipboard-history-paste-refused",
        subject: "A paste from the clipboard history was refused",
        explanation: "A program asked to paste a copy the clipboard history \
                      holds, and the history refused it: as many pastes as \
                      it writes at once were being written, the program's \
                      descriptor could not be made non-blocking, or the copy \
                      asked for is not one it keeps. The program pasted \
                      nothing.",
        remedy: "Paste again; where it repeats with one paste at a time, \
                 report the entry as a defect of atomos.",
        finding: None,
    };
}

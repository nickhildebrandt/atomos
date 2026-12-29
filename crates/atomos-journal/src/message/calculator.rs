// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-calculator, the Calculator of the atomos
//! Desktop: the session of its windows, kept between runs, and the
//! clipboard it pastes from. What it says as every app does -- its
//! translations, its icons, a setting, a calculation's panic -- is said by
//! [`super::desktop`]'s messages.

use super::declaration::messages;

messages! {
    /// The windows of the last session could not be read.
    CALCULATOR_SESSION_NOT_READ = {
        id: "calculator-session-not-read",
        message_id: 0x5d4d_40c5_67df_4dbb_8a5e_af5e_4ad4_6848,
        kind: Operational,
        category: Reliability,
        title: "The Calculator's last session could not be read",
        explanation: "The Calculator keeps its windows, their worksheets \
                      and their history between runs in one file, \
                      ~/.local/share/atomos-calculator/windows. The file is \
                      there but could not be read, or did not read as a \
                      session, for the reason the entry says: the Calculator \
                      starts with a new window, and sets the file aside \
                      beside it as windows.unreadable rather than writing \
                      over it.",
        remedy: "Nothing, where the worksheets need not come back. A file of \
                 another form is a defect of atomos: report it with the file \
                 set aside.",
        finding: None,
    };

    /// The unreadable session could not be set aside.
    CALCULATOR_SESSION_NOT_SET_ASIDE = {
        id: "calculator-session-not-set-aside",
        message_id: 0x15b1_820f_cad4_4901_9b5f_42a0_aab0_e193,
        kind: Operational,
        category: Reliability,
        title: "The Calculator's unreadable session could not be set aside",
        explanation: "The Calculator's session file could not be read, and \
                      setting it aside beside it failed too, for the reason \
                      the entry says -- every name from windows.unreadable \
                      to windows.unreadable.99 taken, or the folder not \
                      writable. The file stays in its place, and no session \
                      is written over it while the Calculator runs: its \
                      windows are not kept for the next start.",
        remedy: "Remove the files set aside before, or the session file \
                 itself, from ~/.local/share/atomos-calculator, and start the \
                 Calculator again.",
        finding: None,
    };

    /// The windows could not be kept for the next start.
    CALCULATOR_SESSION_NOT_WRITTEN = {
        id: "calculator-session-not-written",
        message_id: 0x695b_2a0f_a0cb_424d_98bd_03bf_6537_44c4,
        kind: Operational,
        category: Reliability,
        title: "The Calculator's windows could not be kept",
        explanation: "The Calculator writes its windows, their worksheets and \
                      their history to ~/.local/share/atomos-calculator/windows \
                      as they change. A write failed, for the reason the \
                      entry says -- the file could not be written, or the \
                      thread writing it panicked -- and a toast said so: the \
                      file keeps the session written before.",
        remedy: "See whether ~/.local/share/atomos-calculator may be written \
                 and its disk has room. A panic is a defect of atomos: report \
                 the entry.",
        finding: None,
    };

    /// The clipboard could not be read for a paste.
    CALCULATOR_CLIPBOARD_NOT_READ = {
        id: "calculator-clipboard-not-read",
        message_id: 0x45ba_0aa1_b6c2_4969_b909_64f4_4e22_2ac0,
        kind: Operational,
        category: Reliability,
        title: "The Calculator could not read the clipboard",
        explanation: "The person pasted into the Calculator, and the \
                      clipboard's content could not be read as text, for \
                      the reason the entry says: it holds no text, or the \
                      program that holds it did not hand it over. The \
                      Calculator said that the clipboard holds no text to \
                      paste, and nothing was pasted.",
        remedy: "Copy the text again, and paste. Where the program it was \
                 copied from has ended, the clipboard may be empty.",
        finding: None,
    };

    /// The search provider's helper for calculations could not be started.
    CALCULATOR_SEARCH_NOT_ASKABLE = {
        id: "calculator-search-not-askable",
        message_id: 0x66a5_0820_6eb3_4f70_9878_f4a2_70f4_210d,
        kind: Operational,
        category: Reliability,
        title: "The Calculator's search answers no calculation",
        explanation: "The Calculator's search provider could not start the confined helper that \
                      calculates what the shell's search asks, so the search shows no result of \
                      the Calculator's while it runs. The entry says why.",
        remedy: "See why the helper could not be started: its program missing or its \
                 confinement refused points to the image.",
        finding: None,
    };

    /// A calculation the shell's search asked was not answered.
    CALCULATOR_SEARCH_NOT_ANSWERED = {
        id: "calculator-search-not-answered",
        message_id: 0xa45b_b40c_25a0_44ef_a946_08b0_dc6d_68f8,
        kind: Operational,
        category: Reliability,
        title: "A search's calculation was not answered",
        explanation: "The helper that calculates for the shell's search did not answer one \
                      question in time or failed on it, and the search shows no result of the \
                      Calculator's for it. The next question is asked again.",
        remedy: "Nothing, where it happens now and then. Where every search goes unanswered, \
                 see the helper's own entries.",
        finding: None,
    };

    /// The random numbers of a calculation could not be drawn: it was not
    /// started.
    CALCULATOR_RANDOMNESS_NOT_DRAWN = {
        id: "calculator-randomness-not-drawn",
        message_id: 0x894a_be55_debd_4e4a_a8b1_a943_f5f5_b530,
        kind: Operational,
        category: Reliability,
        title: "The Calculator could not draw a calculation's random numbers",
        explanation: "Each calculation the Calculator starts draws the seed \
                      of its random numbers -- what rand gives -- from the \
                      kernel's randomness. The kernel gave none, for the \
                      reason the entry says, and the calculation was not \
                      started: the Calculator said that it failed, and the \
                      equation stays as it was written.",
        remedy: "Calculate again. Where it stays, the kernel gives the \
                 session no randomness: report the entry as a defect of \
                 atomos.",
        finding: None,
    };
}

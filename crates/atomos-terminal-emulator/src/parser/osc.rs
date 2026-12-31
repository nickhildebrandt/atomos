// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/parser-osc.hh), by Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/parser-osc.hh`; translated into Rust.
//!
//! The operating system commands VTE knows by number: the first parameter
//! of an OSC string names the function (VTE's `VTE_OSC_*`). The numbers
//! VTE leaves out because two terminals gave them different senses stay
//! out: 3 (dtterm's working directory, xterm's property), 10 (rxvt's menu,
//! xterm's text colour) and xterm's 6 (VTE's own working file; xterm's
//! colour mode is 106).

/// An operating system command VTE knows by number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatingSystemCommand {
    /// `CONEMU_EXTENSION`, number 9.
    ConemuExtension,
    /// `EMACS_51`, number 51.
    Emacs51,
    /// `FOOT_FLASH`, number 555.
    FootFlash,
    /// `ITERM2_SHELL_INTEGRATION`, number 133.
    Iterm2ShellIntegration,
    /// `ITERM2_1337`, number 1337.
    Iterm21337,
    /// `KONSOLE_30`, number 30.
    Konsole30,
    /// `KONSOLE_31`, number 31.
    Konsole31,
    /// `RLOGIN_SET_KANJI_MODE`, number 800.
    RloginSetKanjiMode,
    /// `RLOGIN_SPEECH`, number 801.
    RloginSpeech,
    /// `RXVT_SET_BACKGROUND_PIXMAP`, number 20.
    RxvtSetBackgroundPixmap,
    /// `RXVT_SET_COLOR_FG`, number 39.
    RxvtSetColourFg,
    /// `RXVT_SET_COLOR_BG`, number 49.
    RxvtSetColourBg,
    /// `RXVT_DUMP_SCREEN`, number 55.
    RxvtDumpScreen,
    /// `URXVT_SET_LOCALE`, number 701.
    UrxvtSetLocale,
    /// `URXVT_VERSION`, number 702.
    UrxvtVersion,
    /// `URXVT_SET_COLOR_TEXT_ITALIC`, number 704.
    UrxvtSetColourTextItalic,
    /// `URXVT_SET_COLOR_TEXT_BOLD`, number 706.
    UrxvtSetColourTextBold,
    /// `URXVT_SET_COLOR_UNDERLINE`, number 707.
    UrxvtSetColourUnderline,
    /// `URXVT_SET_COLOR_BORDER`, number 708.
    UrxvtSetColourBorder,
    /// `URXVT_SET_FONT`, number 710.
    UrxvtSetFont,
    /// `URXVT_SET_FONT_BOLD`, number 711.
    UrxvtSetFontBold,
    /// `URXVT_SET_FONT_ITALIC`, number 712.
    UrxvtSetFontItalic,
    /// `URXVT_SET_FONT_BOLD_ITALIC`, number 713.
    UrxvtSetFontBoldItalic,
    /// `URXVT_VIEW_UP`, number 720.
    UrxvtViewUp,
    /// `URXVT_VIEW_DOWN`, number 721.
    UrxvtViewDown,
    /// `URXVT_EXTENSION`, number 777.
    UrxvtExtension,
    /// `VTECWF`, number 6.
    Vtecwf,
    /// `VTECWD`, number 7.
    Vtecwd,
    /// `VTEHYPER`, number 8.
    Vtehyper,
    /// `VTE_TERMPROP`, number 666.
    VteTermprop,
    /// `XTERM_SET_WINDOW_AND_ICON_TITLE`, number 0.
    XtermSetWindowAndIconTitle,
    /// `XTERM_SET_ICON_TITLE`, number 1.
    XtermSetIconTitle,
    /// `XTERM_SET_WINDOW_TITLE`, number 2.
    XtermSetWindowTitle,
    /// `XTERM_SET_XPROPERTY`, number 3.
    XtermSetXproperty,
    /// `XTERM_SET_COLOR`, number 4.
    XtermSetColour,
    /// `XTERM_SET_COLOR_SPECIAL`, number 5.
    XtermSetColourSpecial,
    /// `XTERM_SET_COLOR_TEXT_FG`, number 10.
    XtermSetColourTextFg,
    /// `XTERM_SET_COLOR_TEXT_BG`, number 11.
    XtermSetColourTextBg,
    /// `XTERM_SET_COLOR_CURSOR_BG`, number 12.
    XtermSetColourCursorBg,
    /// `XTERM_SET_COLOR_MOUSE_CURSOR_FG`, number 13.
    XtermSetColourMouseCursorFg,
    /// `XTERM_SET_COLOR_MOUSE_CURSOR_BG`, number 14.
    XtermSetColourMouseCursorBg,
    /// `XTERM_SET_COLOR_TEK_FG`, number 15.
    XtermSetColourTekFg,
    /// `XTERM_SET_COLOR_TEK_BG`, number 16.
    XtermSetColourTekBg,
    /// `XTERM_SET_COLOR_HIGHLIGHT_BG`, number 17.
    XtermSetColourHighlightBg,
    /// `XTERM_SET_COLOR_TEK_CURSOR`, number 18.
    XtermSetColourTekCursor,
    /// `XTERM_SET_COLOR_HIGHLIGHT_FG`, number 19.
    XtermSetColourHighlightFg,
    /// `XTERM_SET_CURSOR_NAME`, number 22.
    XtermSetCursorName,
    /// `XTERM_LOGFILE`, number 46.
    XtermLogfile,
    /// `XTERM_SET_FONT`, number 50.
    XtermSetFont,
    /// `XTERM_SET_XSELECTION`, number 52.
    XtermSetXselection,
    /// `XTERM_QUERY_ALLOWED_OPS`, number 60.
    XtermQueryAllowedOps,
    /// `XTERM_QUERY_DISALLOWED_OPS`, number 61.
    XtermQueryDisallowedOps,
    /// `XTERM_QUERY_REPORT_OPS`, number 62.
    XtermQueryReportOps,
    /// `XTERM_RESET_COLOR`, number 104.
    XtermResetColour,
    /// `XTERM_RESET_COLOR_SPECIAL`, number 105.
    XtermResetColourSpecial,
    /// `XTERM_SET_COLOR_MODE`, number 106.
    XtermSetColourMode,
    /// `XTERM_RESET_COLOR_TEXT_FG`, number 110.
    XtermResetColourTextFg,
    /// `XTERM_RESET_COLOR_TEXT_BG`, number 111.
    XtermResetColourTextBg,
    /// `XTERM_RESET_COLOR_CURSOR_BG`, number 112.
    XtermResetColourCursorBg,
    /// `XTERM_RESET_COLOR_MOUSE_CURSOR_FG`, number 113.
    XtermResetColourMouseCursorFg,
    /// `XTERM_RESET_COLOR_MOUSE_CURSOR_BG`, number 114.
    XtermResetColourMouseCursorBg,
    /// `XTERM_RESET_COLOR_TEK_FG`, number 115.
    XtermResetColourTekFg,
    /// `XTERM_RESET_COLOR_TEK_BG`, number 116.
    XtermResetColourTekBg,
    /// `XTERM_RESET_COLOR_HIGHLIGHT_BG`, number 117.
    XtermResetColourHighlightBg,
    /// `XTERM_RESET_COLOR_TEK_CURSOR`, number 118.
    XtermResetColourTekCursor,
    /// `XTERM_RESET_COLOR_HIGHLIGHT_FG`, number 119.
    XtermResetColourHighlightFg,
    /// `YF_RQGWR`, number 8900.
    YfRqgwr,
}

impl OperatingSystemCommand {
    /// The command of `number`, if VTE knows one.
    #[must_use]
    pub const fn from_number(number: i32) -> Option<Self> {
        match number {
            0 => Some(Self::XtermSetWindowAndIconTitle),
            1 => Some(Self::XtermSetIconTitle),
            2 => Some(Self::XtermSetWindowTitle),
            3 => Some(Self::XtermSetXproperty),
            4 => Some(Self::XtermSetColour),
            5 => Some(Self::XtermSetColourSpecial),
            6 => Some(Self::Vtecwf),
            7 => Some(Self::Vtecwd),
            8 => Some(Self::Vtehyper),
            9 => Some(Self::ConemuExtension),
            10 => Some(Self::XtermSetColourTextFg),
            11 => Some(Self::XtermSetColourTextBg),
            12 => Some(Self::XtermSetColourCursorBg),
            13 => Some(Self::XtermSetColourMouseCursorFg),
            14 => Some(Self::XtermSetColourMouseCursorBg),
            15 => Some(Self::XtermSetColourTekFg),
            16 => Some(Self::XtermSetColourTekBg),
            17 => Some(Self::XtermSetColourHighlightBg),
            18 => Some(Self::XtermSetColourTekCursor),
            19 => Some(Self::XtermSetColourHighlightFg),
            20 => Some(Self::RxvtSetBackgroundPixmap),
            22 => Some(Self::XtermSetCursorName),
            30 => Some(Self::Konsole30),
            31 => Some(Self::Konsole31),
            39 => Some(Self::RxvtSetColourFg),
            46 => Some(Self::XtermLogfile),
            49 => Some(Self::RxvtSetColourBg),
            50 => Some(Self::XtermSetFont),
            51 => Some(Self::Emacs51),
            52 => Some(Self::XtermSetXselection),
            55 => Some(Self::RxvtDumpScreen),
            60 => Some(Self::XtermQueryAllowedOps),
            61 => Some(Self::XtermQueryDisallowedOps),
            62 => Some(Self::XtermQueryReportOps),
            104 => Some(Self::XtermResetColour),
            105 => Some(Self::XtermResetColourSpecial),
            106 => Some(Self::XtermSetColourMode),
            110 => Some(Self::XtermResetColourTextFg),
            111 => Some(Self::XtermResetColourTextBg),
            112 => Some(Self::XtermResetColourCursorBg),
            113 => Some(Self::XtermResetColourMouseCursorFg),
            114 => Some(Self::XtermResetColourMouseCursorBg),
            115 => Some(Self::XtermResetColourTekFg),
            116 => Some(Self::XtermResetColourTekBg),
            117 => Some(Self::XtermResetColourHighlightBg),
            118 => Some(Self::XtermResetColourTekCursor),
            119 => Some(Self::XtermResetColourHighlightFg),
            133 => Some(Self::Iterm2ShellIntegration),
            555 => Some(Self::FootFlash),
            666 => Some(Self::VteTermprop),
            701 => Some(Self::UrxvtSetLocale),
            702 => Some(Self::UrxvtVersion),
            704 => Some(Self::UrxvtSetColourTextItalic),
            706 => Some(Self::UrxvtSetColourTextBold),
            707 => Some(Self::UrxvtSetColourUnderline),
            708 => Some(Self::UrxvtSetColourBorder),
            710 => Some(Self::UrxvtSetFont),
            711 => Some(Self::UrxvtSetFontBold),
            712 => Some(Self::UrxvtSetFontItalic),
            713 => Some(Self::UrxvtSetFontBoldItalic),
            720 => Some(Self::UrxvtViewUp),
            721 => Some(Self::UrxvtViewDown),
            777 => Some(Self::UrxvtExtension),
            800 => Some(Self::RloginSetKanjiMode),
            801 => Some(Self::RloginSpeech),
            1337 => Some(Self::Iterm21337),
            8900 => Some(Self::YfRqgwr),
            _ => None,
        }
    }

    /// The command's number.
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::ConemuExtension => 9,
            Self::Emacs51 => 51,
            Self::FootFlash => 555,
            Self::Iterm2ShellIntegration => 133,
            Self::Iterm21337 => 1337,
            Self::Konsole30 => 30,
            Self::Konsole31 => 31,
            Self::RloginSetKanjiMode => 800,
            Self::RloginSpeech => 801,
            Self::RxvtSetBackgroundPixmap => 20,
            Self::RxvtSetColourFg => 39,
            Self::RxvtSetColourBg => 49,
            Self::RxvtDumpScreen => 55,
            Self::UrxvtSetLocale => 701,
            Self::UrxvtVersion => 702,
            Self::UrxvtSetColourTextItalic => 704,
            Self::UrxvtSetColourTextBold => 706,
            Self::UrxvtSetColourUnderline => 707,
            Self::UrxvtSetColourBorder => 708,
            Self::UrxvtSetFont => 710,
            Self::UrxvtSetFontBold => 711,
            Self::UrxvtSetFontItalic => 712,
            Self::UrxvtSetFontBoldItalic => 713,
            Self::UrxvtViewUp => 720,
            Self::UrxvtViewDown => 721,
            Self::UrxvtExtension => 777,
            Self::Vtecwf => 6,
            Self::Vtecwd => 7,
            Self::Vtehyper => 8,
            Self::VteTermprop => 666,
            Self::XtermSetWindowAndIconTitle => 0,
            Self::XtermSetIconTitle => 1,
            Self::XtermSetWindowTitle => 2,
            Self::XtermSetXproperty => 3,
            Self::XtermSetColour => 4,
            Self::XtermSetColourSpecial => 5,
            Self::XtermSetColourTextFg => 10,
            Self::XtermSetColourTextBg => 11,
            Self::XtermSetColourCursorBg => 12,
            Self::XtermSetColourMouseCursorFg => 13,
            Self::XtermSetColourMouseCursorBg => 14,
            Self::XtermSetColourTekFg => 15,
            Self::XtermSetColourTekBg => 16,
            Self::XtermSetColourHighlightBg => 17,
            Self::XtermSetColourTekCursor => 18,
            Self::XtermSetColourHighlightFg => 19,
            Self::XtermSetCursorName => 22,
            Self::XtermLogfile => 46,
            Self::XtermSetFont => 50,
            Self::XtermSetXselection => 52,
            Self::XtermQueryAllowedOps => 60,
            Self::XtermQueryDisallowedOps => 61,
            Self::XtermQueryReportOps => 62,
            Self::XtermResetColour => 104,
            Self::XtermResetColourSpecial => 105,
            Self::XtermSetColourMode => 106,
            Self::XtermResetColourTextFg => 110,
            Self::XtermResetColourTextBg => 111,
            Self::XtermResetColourCursorBg => 112,
            Self::XtermResetColourMouseCursorFg => 113,
            Self::XtermResetColourMouseCursorBg => 114,
            Self::XtermResetColourTekFg => 115,
            Self::XtermResetColourTekBg => 116,
            Self::XtermResetColourHighlightBg => 117,
            Self::XtermResetColourTekCursor => 118,
            Self::XtermResetColourHighlightFg => 119,
            Self::YfRqgwr => 8900,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OperatingSystemCommand;

    /// Verifies: REQ-TERMINAL-1. Technique: exhaustive. Oracle: VTE 0.80.1's
    /// parser-osc.hh.
    #[test]
    fn each_number_vte_knows_names_its_command_and_no_other_number_names_one() {
        let known = [
            (9, OperatingSystemCommand::ConemuExtension),
            (51, OperatingSystemCommand::Emacs51),
            (555, OperatingSystemCommand::FootFlash),
            (133, OperatingSystemCommand::Iterm2ShellIntegration),
            (1337, OperatingSystemCommand::Iterm21337),
            (30, OperatingSystemCommand::Konsole30),
            (31, OperatingSystemCommand::Konsole31),
            (800, OperatingSystemCommand::RloginSetKanjiMode),
            (801, OperatingSystemCommand::RloginSpeech),
            (20, OperatingSystemCommand::RxvtSetBackgroundPixmap),
            (39, OperatingSystemCommand::RxvtSetColourFg),
            (49, OperatingSystemCommand::RxvtSetColourBg),
            (55, OperatingSystemCommand::RxvtDumpScreen),
            (701, OperatingSystemCommand::UrxvtSetLocale),
            (702, OperatingSystemCommand::UrxvtVersion),
            (704, OperatingSystemCommand::UrxvtSetColourTextItalic),
            (706, OperatingSystemCommand::UrxvtSetColourTextBold),
            (707, OperatingSystemCommand::UrxvtSetColourUnderline),
            (708, OperatingSystemCommand::UrxvtSetColourBorder),
            (710, OperatingSystemCommand::UrxvtSetFont),
            (711, OperatingSystemCommand::UrxvtSetFontBold),
            (712, OperatingSystemCommand::UrxvtSetFontItalic),
            (713, OperatingSystemCommand::UrxvtSetFontBoldItalic),
            (720, OperatingSystemCommand::UrxvtViewUp),
            (721, OperatingSystemCommand::UrxvtViewDown),
            (777, OperatingSystemCommand::UrxvtExtension),
            (6, OperatingSystemCommand::Vtecwf),
            (7, OperatingSystemCommand::Vtecwd),
            (8, OperatingSystemCommand::Vtehyper),
            (666, OperatingSystemCommand::VteTermprop),
            (0, OperatingSystemCommand::XtermSetWindowAndIconTitle),
            (1, OperatingSystemCommand::XtermSetIconTitle),
            (2, OperatingSystemCommand::XtermSetWindowTitle),
            (3, OperatingSystemCommand::XtermSetXproperty),
            (4, OperatingSystemCommand::XtermSetColour),
            (5, OperatingSystemCommand::XtermSetColourSpecial),
            (10, OperatingSystemCommand::XtermSetColourTextFg),
            (11, OperatingSystemCommand::XtermSetColourTextBg),
            (12, OperatingSystemCommand::XtermSetColourCursorBg),
            (13, OperatingSystemCommand::XtermSetColourMouseCursorFg),
            (14, OperatingSystemCommand::XtermSetColourMouseCursorBg),
            (15, OperatingSystemCommand::XtermSetColourTekFg),
            (16, OperatingSystemCommand::XtermSetColourTekBg),
            (17, OperatingSystemCommand::XtermSetColourHighlightBg),
            (18, OperatingSystemCommand::XtermSetColourTekCursor),
            (19, OperatingSystemCommand::XtermSetColourHighlightFg),
            (22, OperatingSystemCommand::XtermSetCursorName),
            (46, OperatingSystemCommand::XtermLogfile),
            (50, OperatingSystemCommand::XtermSetFont),
            (52, OperatingSystemCommand::XtermSetXselection),
            (60, OperatingSystemCommand::XtermQueryAllowedOps),
            (61, OperatingSystemCommand::XtermQueryDisallowedOps),
            (62, OperatingSystemCommand::XtermQueryReportOps),
            (104, OperatingSystemCommand::XtermResetColour),
            (105, OperatingSystemCommand::XtermResetColourSpecial),
            (106, OperatingSystemCommand::XtermSetColourMode),
            (110, OperatingSystemCommand::XtermResetColourTextFg),
            (111, OperatingSystemCommand::XtermResetColourTextBg),
            (112, OperatingSystemCommand::XtermResetColourCursorBg),
            (113, OperatingSystemCommand::XtermResetColourMouseCursorFg),
            (114, OperatingSystemCommand::XtermResetColourMouseCursorBg),
            (115, OperatingSystemCommand::XtermResetColourTekFg),
            (116, OperatingSystemCommand::XtermResetColourTekBg),
            (117, OperatingSystemCommand::XtermResetColourHighlightBg),
            (118, OperatingSystemCommand::XtermResetColourTekCursor),
            (119, OperatingSystemCommand::XtermResetColourHighlightFg),
            (8900, OperatingSystemCommand::YfRqgwr),
        ];
        for (number, command) in known {
            assert_eq!(OperatingSystemCommand::from_number(number), Some(command));
            assert_eq!(command.number(), number);
        }
        let numbers: Vec<i32> = known.iter().map(|&(number, _)| number).collect();
        for number in -1..10_000 {
            if !numbers.contains(&number) {
                assert_eq!(
                    OperatingSystemCommand::from_number(number),
                    None,
                    "{number}"
                );
            }
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/vteseq.cc), by Red Hat, Inc., David Herrmann and
// Christian Persch, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/vteseq.cc`; generated once from VTE's order of
//! commands and its comments, every command VTE compiles out kept as an
//! empty arm.
//!
//! The dispatch of each function to its handler, in the order of VTE's
//! parser-seq.py, generated once from it and from vteseq.cc: a function VTE
//! does not carry out keeps its own arm and VTE's comment on it.

use super::State;
use crate::parser::{Command, Sequence};

impl State {
    /// Carries out the function `sequence` codes for (VTE's dispatch in
    /// `process_incoming_utf8`, its handlers generated from parser-seq.py).
    /// A function VTE does not implement does nothing; VTE's comment on it,
    /// which says what it would do, stands at its arm.
    #[expect(
        clippy::match_same_arms,
        reason = "each function VTE does not implement keeps its own arm and VTE's comment"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm a function, as VTE's table has them"
    )]
    pub(super) fn dispatch(&mut self, sequence: &Sequence) {
        match sequence.command() {
            Command::None => {}
            Command::Graphic => self.graphic(sequence),
            // ACK - acknowledge
            //
            // References: ECMA-48 § 8.3.1
            //             ECMA-16 § 3.1.6
            Command::Ack => {}
            Command::Acs => self.acs(sequence),
            Command::Bel => self.bel(sequence),
            // BPH - break permitted here
            //
            // References: ECMA-48 § 8.3.4
            //
            // Not worth implementing.
            Command::Bph => {}
            Command::Bs => self.bs(sequence),
            Command::Cbt => self.cbt(sequence),
            // CCH - cancel character
            // Indicates that the CCH and the preceding graphic character
            // (including SPACE (2/0)) in the data stream should be ignored.
            // If CCH is not preceded by a graphic character but by a
            // control function instead, CCH is ignored.
            //
            // References: ECMA-48 § 8.3.8
            //
            // Not worth implementing.
            Command::Cch => {}
            Command::Cha => self.cha(sequence),
            Command::Cht => self.cht(sequence),
            // CMD - coding method delimiter
            //
            // References: ECMA-35 § 15.3
            //             ECMA-48 § 8.3.11
            //
            // Not worth implementing.
            Command::Cmd => {}
            Command::Cnl => self.cnl(sequence),
            Command::Cpl => self.cpl(sequence),
            Command::Cr => self.cr(sequence),
            Command::Ctc => self.ctc(sequence),
            Command::Cub => self.cub(sequence),
            Command::Cud => self.cud(sequence),
            Command::Cuf => self.cuf(sequence),
            Command::Cup => self.cup(sequence),
            Command::Cuu => self.cuu(sequence),
            // CVT - cursor line tabulation
            // Move the cursor @args[0] positions down. The cursor stops at the
            // bottom margin. If it was already moved further, it stops at the
            // bottom line. (presentation)
            //
            // Arguments:
            //   args[0]: number of positions
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.23
            Command::Cvt => {}
            // CnD - Cn-designate
            //
            // Designate a set of control functions.
            //
            // References: ECMA-35 § 14.2
            //             ISO 2375 IR
            Command::Cnd => {}
            Command::Da1 => self.da1(sequence),
            Command::Da2 => self.da2(sequence),
            Command::Da3 => self.da3(sequence),
            // DAQ - define area qualification
            //
            // Arguments:
            //   args[0]: type
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.25, § 6.5.2
            Command::Daq => {}
            // DC1 - device-control-1 or XON
            // This clears any previous XOFF and resumes terminal-transmission.
            //
            // References: ECMA-48 § 8.3.28
            Command::Dc1 => {}
            // DC2 - device-control-2
            //
            // References: ECMA-48 § 8.3.29
            //
            // Not implemented.
            Command::Dc2 => {}
            // DC3 - device-control-3 or XOFF
            // Stops terminal transmission. No further characters are sent until
            // an XON is received.
            //
            // References: ECMA-48 § 8.3.30
            Command::Dc3 => {}
            // DC4 - device-control-4
            //
            // References: ECMA-48 § 8.3.31
            //
            // Not implemented.
            Command::Dc4 => {}
            Command::Dch => self.dch(sequence),
            // DECAC - assign color
            // Assign the color used for normal text.
            //
            // Arguments:
            //   @args[0]: item; 1 for normal text, 2 for the text in the window frame
            //   @args[1]: foreground color palette index (0..15)
            //   @args[2]: background color palette index (0..15)
            //
            // References: VT525
            Command::Decac => {}
            Command::Decaln => self.decaln(sequence),
            // DECANM: not among VTE 0.80.1's handlers; it does nothing.
            Command::Decanm => {}
            // DECARR - auto repeat rate
            // Sets the key autorepeat rate in from @args[0] in keys/s.
            // 0…5 are mapped to 0/s, 6…15 to 10/s, 16…30 to 30/s.
            // Other values are ignored. The default is 30.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decarr => {}
            // DECATC - alternate text color
            // Assign the color used for attribute combinations text.
            //
            // Arguments:
            //   @args[0]: selects the attribute combinations from a
            //     value table (0 = normal, 1 = bold, 2 = reverse,
            //     3 = (single) underline, 4 = blink; then 5…15
            //     encode the combinations)
            //   @args[1]: foreground color palette index (0..15)
            //   @args[2]: background color palette index (0..15)
            //
            // References: VT525
            Command::Decatc => {}
            // DECAUPSS - assign user preferred supplemental sets
            // Sets a supplemental charset as user preferred.
            // Arguments:
            //   @args[0]: charset designator:
            //     0 = DEC, Latin 1/2
            //     1 = Latin 5/7, ISO Cyrillic, ISO Hebrew
            //   DATA: the charset, as in a ECMA-35 charset designation
            //     sequence (sans the ESC); but only some charsets are
            //     supported.
            //
            // Default: DEC Supplemental Graphic set.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decaupss => {}
            Command::Decbi => self.decbi(sequence),
            Command::Deccara => self.deccara(sequence),
            // DECCKD - copy key default
            // Copy the defaults from one key to another.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decckd => {}
            Command::Deccra => self.deccra(sequence),
            // DECCRTST - CRT saver time
            // Sets the CRT saver timer. When DECCRTSM is set, the
            // screen blanks when the time elapsed since the last
            // keystroke or output is greater than the time set here.
            //
            // Arguments:
            //   args[0]: the time in minutes (0…60) (0 = never)
            //
            // Default: 15
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Deccrtst => {}
            Command::Decdc => self.decdc(sequence),
            // DECDHL_BH - double-width-double-height-line: bottom half
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::DecdhlBh => {}
            // DECDHL_TH - double-width-double-height-line: top half
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::DecdhlTh => {}
            // DECDLD - dynamically redefinable character sets extension
            // Loads a soft font for a DRCS charset from SIXEL data
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decdld => {}
            // DECDLD - down line load allocation
            // Sets the number of DRCSes allowed per sesion
            // (monochrome terminals only).
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decdlda => {}
            // DECDMAC - define-macro
            // Define a macro that can be executed by DECINVM.
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decdmac => {}
            // DECDWL - double-width-single-height-line
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decdwl => {}
            // DECEFR - enable-filter-rectangle
            // Defines the coordinates of a filter rectangle (top, left, bottom,
            // right as @args[0] to @args[3]) and activates it.
            // Anytime the locator is detected outside of the filter rectangle, an
            // outside rectangle event is generated and the rectangle is disabled.
            // Filter rectangles are always treated as "one-shot" events. Any
            // parameters that are omitted default to the current locator position.
            // If all parameters are omitted, any locator motion will be reported.
            // DECELR always cancels any prevous rectangle definition.
            //
            // The locator is usually associated with the mouse-cursor, but based
            // on cells instead of pixels. See DECELR how to initialize and enable
            // it. DECELR can also enable pixel-mode instead of cell-mode.
            //
            // References: VT525
            //
            // TODO: implement
            Command::Decefr => {}
            // DECELF - enable-local-functions
            // Enable or disable keys to perform local functions like
            // copy/paster, panning and window resize.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decelf => {}
            // DECELR - enable-locator-reporting
            // This changes the locator-reporting mode. @args[0] specifies the mode
            // to set, 0 disables locator-reporting, 1 enables it continuously, 2
            // enables it for a single report. @args[1] specifies the
            // precision-mode. 0 and 2 set the reporting to cell-precision, 1 sets
            // pixel-precision.
            //
            // Defaults:
            //   args[0]: 0
            //   args[1]: 0
            //
            // References: VT525
            //
            // TODO: implement
            Command::Decelr => {}
            Command::Decera => self.decera(sequence),
            // DECES - enable session
            // Makes this session active as if by the Session key;
            // that is, makes the session receiving this command the
            // session receiving keyboard input.
            //
            // References: VT525
            //
            // VTE does not support sessions.
            Command::Deces => {}
            Command::Decfi => self.decfi(sequence),
            // DECFNK - function key (or XTERM bracketed paste)
            //
            // References: VT525
            //             XTERM
            Command::Decfnk => {}
            Command::Decfra => self.decfra(sequence),
            Command::Decic => self.decic(sequence),
            // DECINVM - invoke-macro
            // Invokes a macro defined by DECDMAC.
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decinvm => {}
            // DECKBD - keyboard-language-selection
            // Selects a keyboard language.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Deckbd => {}
            Command::Deckpam => self.deckpam(sequence),
            Command::Deckpnm => self.deckpnm(sequence),
            // DECLANS - load answerback message
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Declans => {}
            // DECLBAN - load banner message
            // Loads a banner message that will be displayed in double size
            // characters when the terminal powers up.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Declban => {}
            // DECLBD - locator button define
            //
            // References: VT330
            Command::Declbd => {}
            // DECLFKC - local-function-key-control
            // Select the action for local function keys.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Declfkc => {}
            // DECLL - load-leds
            // Sets the keyboard LEDs when in DECKLHIM mode.
            //
            // Arguments:
            //   args[0]: which LED to change to which state
            //     0: NumLock, CapsLock, ScrollLock off
            //     1, 21: NumLock on/off
            //     2, 22: CapsLock on/off
            //     3, 23: ScrollLock on/off
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decll => {}
            // DECLTOD - load-time-of-day
            // Sets the clock.
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decltod => {}
            // DECPAK - program alphanumeric key
            // Program alphanumeric keys to send different codes or perform actions.
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decpak => {}
            // DECPCTERM - pcterm-mode
            // This enters/exits the PCTerm mode. Default mode is VT-mode. It can
            // also select parameters for scancode/keycode mappings in SCO mode.
            //
            // References: VT525
            //
            // Definitely not worth implementing.
            Command::Decpcterm => {}
            Command::DecpctermOrXtermRpm => self.decpcterm_or_xterm_rpm(sequence),
            // DECPFK - program function key
            // Program function keys to send different codes or perform actions.
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decpfk => {}
            // DECPKA - program-key-action
            // Sets whether DECPFK, DECPAK, DECCD, DECUDK can reprogram keys.
            //
            // Arguments:
            //   args[0]:
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decpka => {}
            // DECPKFMR - program-key-free-memory-report
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decpkfmr => {}
            // DECPS - play sound
            // Plays a note. Arguments:
            //   @args[0]: the volume. 0 = off, 1…3 = low, 4…7 = high
            //   @args[1]: the duration, in multiples of 1s/32
            //   @args[2..]: the note(s); from 1 = C5, 2 = C♯5 … to 25 = C7
            //
            // Defaults:
            //   @args[0]: no default
            //   @args[1]: no default
            //   @args[2..]: no default
            //
            // Note that a VT525 is specified to store only 16 notes at a time.
            //
            // Note that while the VT520/525 programming manual documents the
            // DECPS sequence on page 5-89 with only one note, in the Setup
            // section on page 2-60 it shows the sequence taking multiple notes
            // (likely up to the maximum number or parameters the VT525
            // supports in CSI sequences, which is at least 16 as per DEC STD 070).
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decps => {}
            Command::Decrara => self.decrara(sequence),
            Command::Decrc => self.decrc(sequence),
            // DECREGIS - ReGIS graphics
            //
            // References: VT330
            Command::Decregis => {}
            Command::Decreqtparm => self.decreqtparm(sequence),
            Command::DecreqtparmOrWycdir => self.decreqtparm_or_wycdir(sequence),
            Command::Decrqcra => self.decrqcra(sequence),
            Command::Decrqde => self.decrqde(sequence),
            // DECRQKT - request-key-type
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decrqkt => {}
            // DECRQLP - request-locator-position
            // See DECELR for locator-information.
            //
            // References: VT525
            //
            // TODO: document and implement
            Command::Decrqlp => {}
            Command::DecrqmDec => self.decrqm_dec(sequence),
            Command::DecrqmEcma => self.decrqm_ecma(sequence),
            // DECRQPKFM - request-program-key-free-memory
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decrqpkfm => {}
            Command::Decrqpsr => self.decrqpsr(sequence),
            Command::Decrqss => self.decrqss(sequence),
            Command::Decrqtsr => self.decrqtsr(sequence),
            // DECRQUPSS - request-user-preferred-supplemental-set
            // Requests the user-preferred supplemental set.
            //
            // Reply: DECAUPSS
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decrqupss => {}
            Command::DecrqupssOrKittyKeyboardQuery => {
                self.decrqupss_or_kitty_keyboard_query(sequence);
            }
            // DECRSPS - restore presentation state
            // Restores terminal state from a DECRQPSR response.
            //
            // References: VT525
            //             DEC STD 070 p5–197ff
            Command::Decrsps => {}
            // DECRSTS - restore terminal state
            // Restore terminal state from a DECRQTSR response.
            //
            // References: VT525
            //             DEC STD 070 p5–206ff
            Command::Decrsts => {}
            Command::Decsace => self.decsace(sequence),
            // DECSASD - select-active-status-display
            // Selects between main screen and status line.
            //
            // Arguments:
            //   args[0]:
            //     0: main screen
            //     1: status line
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsasd => {}
            Command::Decsc => self.decsc(sequence),
            // DECSCA - select character protection attribute
            // Sets whether characters inserted are protected or not.
            // Protected characters will not be erased by DECSED or DECSEL.
            // SGR attributes are unchanged.
            //
            // Arguments:
            //   args[0]:
            //     0, 2: not protected
            //     1: protected
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            Command::Decsca => {}
            Command::Decscl => self.decscl(sequence),
            // DECSCP - select-communication-port
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decscp => {}
            // DECSCPP - select-columns-per-page
            // Select columns per page. The number of rows is unaffected by this.
            // @args[0] selectes the number of columns (width), DEC only defines 80
            // and 132, but we allow any integer here. 0 is equivalent to 80.
            // Page content is *not* cleared and the cursor is left untouched.
            // However, if the page is reduced in width and the cursor would be
            // outside the visible region, it's set to the right border. Newly added
            // cells are cleared. No data is retained outside the visible region.
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // FIXMEchpe: implement this instead of deprecated DECCOLM
            Command::Decscpp => {}
            // DECSCS - select-communication-speed
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decscs => {}
            Command::Decscusr => self.decscusr(sequence),
            // DECSDDT - select-disconnect-delay-time
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsddt => {}
            // DECSDPT - select-digital-printed-data-type
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsdpt => {}
            Command::Decsed => self.decsed(sequence),
            Command::Decsel => self.decsel(sequence),
            Command::Decsera => self.decsera(sequence),
            // DECSEST - energy saver time
            // Sets the enerty saver timer. When DECCRTSM is set, the
            // screen switches to suspend mode when the time elapsed
            // since the last keystroke or output is greater than the
            // time set here.
            //
            // Arguments:
            //   args[0]: the time in minutes (0…60) (0 = never)
            //
            // Default: 15
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsest => {}
            // DECSFC - select-flow-control
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsfc => {}
            Command::Decsgr => self.decsgr(sequence),
            // DECSIXEL - SIXEL graphics
            // Image data in DECSIXEL format.
            //
            // Arguments:
            //  args[0]: macro parameter (should always use 0 and use DECGRA instead)
            //    See DEC PPLV Table 5–2 in § 5.4.1.1 for more information.
            //  args[1]: background
            //    0: device default (same as 2)
            //    1: pixels with colour 0 retain the colour
            //    2: pixels with colour 0 are set to the current background
            //    5: OR mode (nonstandard NetBSD/x68k extension, see
            //       [https://qiita.com/arakiken/items/26f6c67da5a9f9f907ac])
            //  args[2]: horizontal grid size in the unit set by SSU
            //  args[3]: image ID (range 0..1024) (nonstandard RLogin extension)
            //
            // Defaults:
            //   args[0]: 0
            //   args[1]: 2 (1 for printers)
            //   args[2]: no default
            //   args[3]: no default
            //
            // References: VT330
            //             DEC PPLV2 § 5.4
            Command::Decsixel => {}
            // DECSKCV - set-key-click-volume
            // Sets the key click volume.
            //
            // Arguments:
            //   args[0]: the volume setting
            //     0, 5…8: high
            //     1: off
            //     2…4: low
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decskcv => {}
            // DECSLCK - set-lock-key-style
            // Allow host control of the CapsLock key
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decslck => {}
            // DECSLE - select-locator-events
            //
            // References: VT330
            //
            // TODO: implement
            Command::Decsle => {}
            Command::Decslpp => self.decslpp(sequence),
            Command::DecslppOrXtermWm => self.decslpp_or_xterm_wm(sequence),
            Command::Decslrm => self.decslrm(sequence),
            Command::DecslrmOrScosc => self.decslrm_or_scosc(sequence),
            // DECSMBV - set-margin-bell-volume
            // Sets the margin bell volume.
            //
            // Arguments:
            //   args[0]: the volume setting
            //     0, 1: off
            //     2…4: low
            //     5…8: high
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsmbv => {}
            // DECSMKR - select-modifier-key-reporting
            // Make modifier keys send extended keyboard reports (DECEKBD)
            // when pressed or released in key position mode (DECKPM).
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsmkr => {}
            // DECSNLS - set-lines-per-screen
            // Sets the number of lines per screen.
            // DEC only supports 26, 42, 53 lines here; but VTE has no
            // such restriction.
            //
            // Arguments:
            //   args[0]: the number of lines
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: VT525
            //
            // FIXMEchpe: implement this
            Command::Decsnls => {}
            // DECSPMA - session page memory allocation
            // Allocate pages of 25 lines to each session.
            //
            // References: VT525
            //
            // VTE does not support sessions.
            Command::Decspma => {}
            // DECSPP - set-port-parameter
            // Sets parameters for the communications or printer port.
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decspp => {}
            // DECSPPCS - select-pro-printer-character-set
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsppcs => {}
            // DECSPRTT - select-printer-type
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsprtt => {}
            Command::Decsr => self.decsr(sequence),
            // DECSRFR - select-refresh-rate
            // [...]
            //
            // References: VT510
            //
            // Probably not worth implementing.
            Command::Decsrfr => {}
            // DECSSCLS - set-scroll-speed
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decsscls => {}
            // DECSSDT - select-status-display-line-type
            // Sets the type of status line shown.
            //
            // Arguments:
            //   args[0]: the type
            //     0: no status line
            //     1: indicator status line
            //     2: host-writable status line
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // Not worth implementing.
            Command::Decssdt => {}
            // DECSSL - select-setup-language
            //
            // Selects set-up language
            //
            // References: VT525
            //
            // VTE does not implement a set-up.
            //
            // or:
            //
            // WYDRBX - draw a box
            //
            // References: WY370
            Command::Decssl => {}
            Command::Decst8c => self.decst8c(sequence),
            Command::Decstbm => self.decstbm(sequence),
            // DECSTGLT - select color lookup table
            // Selects color mapping.
            //
            // Arguments:
            //   args[0]: mode
            //     0: Text colors are shown in monochrome or grey levels
            //     1: Text attributes (bold, blink, reverse, (single) underline,
            //        and any combinations thereof) are shown with alternate
            //        colors (defined by set-up), plus the attribute
            //     2: Like 1, but attributes are only represented by the color
            //     3: Text color as specified by SGR, and attributes
            //        as specified.
            //
            // Defaults:
            //   args[0]: 3
            //
            // Set-up default: 3
            //
            // References: VT525
            //
            // Maybe worth implementing.
            Command::Decstglt => {}
            Command::Decstr => self.decstr(sequence),
            // DECSTRL - set-transmit-rate-limit
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decstrl => {}
            // DECSTUI - set terminal unit ID
            // Sets the terminal unit ID that DA3 reports.
            //
            // References: VT525
            //
            // VTE does not implement this.
            Command::Decstui => {}
            // DECSWBV - set-warning-bell-volume
            // Sets the warning bell volume.
            //
            // Arguments:
            //   args[0]: the volume setting
            //     0, 5…8: high
            //     1: off
            //     2…4: low
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decswbv => {}
            // DECSWL - single-width-single-height-line
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Decswl => {}
            // DECSZS - select zero symbol
            // Selects the zero glyph shape.
            //
            // Aguments:
            //   args[0]: shape
            //     0: oval zero
            //     1: zero with slash
            //     2: zero with dot
            //
            // Default:
            //  args[0]: 0
            //
            // References: VT525
            //
            // Maybe worth implementing; could use the opentype "zero" feature
            // to get the slashed zero.
            Command::Decszs => {}
            // DECTID - select-terminal-id
            // Selects the response to DA1.
            // [...]
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::Dectid => {}
            // DECTME - terminal-mode-emulation
            // Selects the terminal emulation mode.
            // Available values are various VTxxx, Wyse, TVI, ADDS, SCO
            // terminals.
            // Changing the emulation mode effects a soft reset.
            //
            // References: VT525
            //
            // Not worth implementing.
            Command::Dectme => {}
            // DECTST - invoke-confidence-test
            // Executes self-tests.
            //
            // Arguments:
            //   args[0]: 4
            //   args[1]: which test to perform
            //
            // References: VT525
            //
            // Not worth implementing.
            Command::Dectst => {}
            // DECUDK - user define keys
            // Loads key definitions.
            //
            // References: VT525
            //
            // For security reasons, VTE does not implement this.
            Command::Decudk => {}
            // DECUS - update session
            //
            // References: VT525
            //
            // VTE does not support sessions.
            Command::Decus => {}
            Command::Dl => self.dl(sequence),
            // DLE - data link escape
            // Supplementary transmission control functions.
            //
            // References: ECMA-48 § 8.3.33
            //             ECMA-16 § 3.1.7
            //             ECMA-37
            //
            // Not worth implementing.
            Command::Dle => {}
            // DMI - disable manual input
            //
            // References: ECMA-48 § 8.3.34
            //
            // Probably not worth implementing.
            Command::Dmi => {}
            // DOCS - designate other coding systyem
            //
            // References: ECMA-35 § 15.4
            //             ISO 2375 IR
            //
            // TODO: implement (GNOME bug 787228
            // (<https://bugzilla.gnome.org/show_bug.cgi?id=787228>))
            Command::Docs => {}
            Command::DsrDec => self.dsr_dec(sequence),
            Command::DsrEcma => self.dsr_ecma(sequence),
            // DTA - dimension text area
            // Set the dimension of the text area.
            //
            // Arguments:
            //  args[0]:
            //  args[1]:
            //
            // Defaults:
            //   args[0]: no default
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.36
            Command::Dta => {}
            // EA - erase in area
            // Erase some/all character positions in the qualified area.
            //
            // Arguments:
            //  args[0]: type
            //    0 = Erase the active position and all positions to the end
            //        of the qualified area (inclusive).
            //    1 = Erase from the beginning of the qualified area to
            //        the active position (inclusive).
            //    2 = Erase all of the qualified area.
            //
            // Defaults:
            //   args[0]: 0
            //
            // If ERM is set, erases only non-protected areas; if
            // ERM is reset, erases all areas.
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.37
            //             Terminal-wg/bidi
            Command::Ea => {}
            Command::Ech => self.ech(sequence),
            Command::Ed => self.ed(sequence),
            // EF - erase in field
            // Erases characters in the active field.
            //
            // Arguments:
            //   args[0]: mode
            //    0 = Erase the active position and all positions to the end
            //        of the field (inclusive).
            //    1 = Erase from the beginning of the field to
            //        the active position (inclusive).
            //    2 = Erase all of the qualified area.
            //
            // Defaults:
            //   args[0]: 0
            //
            // If ERM is set, erases only non-protected characters; if
            // ERM is reset, erases all characters.
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.40
            //             Terminal-wg/bidi
            Command::Ef => {}
            Command::El => self.el(sequence),
            // EM - end of medium
            //
            // References: ECMA-48 § 8.3.42
            Command::Em => {}
            // DMI - enable manual input
            //
            // References: ECMA-48 § 8.3.43
            //
            // Probably not worth implementing.
            Command::Emi => {}
            // ENQ - enquiry
            // Transmit the answerback-string. If none is set, do nothing.
            //
            // References: ECMA-48 § 8.3.44
            //             ECMA-16 § 3.1.5
            Command::Enq => {}
            // EOT - end of transmission
            //
            // References: ECMA-48 § 8.3.45
            //             ECMA-16 § 3.1.4
            //
            // Not worth implementing.
            Command::Eot => {}
            // EPA - end of guarded area
            // Marks the end of an area of positions (presentation)
            // that are protected; the beginning of the area was
            // marked by SPA.
            //
            // The contents of the area will be protected against
            // alteration, transfer (depending on the GATM setting),
            // and erasure (depending on the ERM setting).
            //
            // References: ECMA-48 § 8.3.46
            Command::Epa => {}
            // ESA - end of selected area
            // Marks the end of an area of positions (presentation)
            // that are selected for transfer; the beginning of the area
            // was marked by SSA.
            //
            // References: ECMA-48 § 8.3.47
            Command::Esa => {}
            // ETB - end of transmission block
            //
            // References: ECMA-48 § 8.3.49
            //             ECMA-16 § 3.1.10
            //
            // Not worth implementing.
            Command::Etb => {}
            // ETX - end of text
            //
            // References: ECMA-48 § 8.3.49
            //             ECMA-16 § 3.1.3
            //
            // Not worth implementing.
            Command::Etx => {}
            Command::Ff => self.ff(sequence),
            // FNK - function key
            //
            // Arguments:
            //  args[0]: function key that was operated
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.52
            //
            // Probably not worth implementing.
            Command::Fnk => {}
            // FNT - font selection
            // Select the font to be used by subsequent SGR 10…19.
            //
            // Arguments:
            //  args[0]: the font 0…9
            //  args[1]: font identifier
            //
            // Defaults:
            //   args[0]: 0
            //   args[1]: 0
            //
            // References: ECMA-48 § 8.3.53
            //
            // Probably not worth implementing.
            Command::Fnt => {}
            // GCC - graphic character combination
            // Two or more graphic characters that follow should be
            // imaged as one symbol.
            //
            // Arguments:
            //  args[0]: mode
            //    0 = Combine the following two graphic characters
            //    1 = Start of string of characters to be combined
            //    2 = End of string of characters to be combined
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.54
            //             ECMA-43 Annex C
            Command::Gcc => {}
            // GSM - graphic size modification
            //
            // Arguments:
            //  args[0]: height as percentage of height set by GSS
            //  args[1]: width as percentage of width set by GSS
            //
            // Defaults:
            //   args[0]: 100
            //   args[0]: 100
            //
            // References: ECMA-48 § 8.3.55
            //
            // Not applicable to VTE.
            Command::Gsm => {}
            // GSM - graphic size selection
            //
            // Arguments:
            //  args[0]: size in the unit set by SSU
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.56
            //
            // Not applicable to VTE.
            Command::Gss => {}
            // GnDm - Gn-designate multibyte 9m-charset
            //
            // Designate multibyte character sets to G-sets.
            //
            // References: ECMA-35 § 14.3
            //             ISO 2375 IR
            Command::Gndmm => {}
            Command::Gndm => self.gndm(sequence),
            Command::Hpa => self.hpa(sequence),
            // HPB - horizontal position backward
            // Move the active position (data) to the backward by @args[0] positions
            // in the active line.
            //
            // Arguments:
            //   args[0]: number of positions to move
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.58
            Command::Hpb => {}
            Command::Hpr => self.hpr(sequence),
            Command::Ht => self.ht(sequence),
            Command::Htj => self.htj(sequence),
            Command::Hts => self.hts(sequence),
            Command::Hvp => self.hvp(sequence),
            Command::Ich => self.ich(sequence),
            // IDCS - identify device control string
            //
            // Arguments:
            //   args[0]: mode
            //     1 = reserved for use with SRTM mode
            //     2 = reservewd for DRCS according to ECMA-35
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.65
            Command::Idcs => {}
            // IGS - identify graphic subrepertoire
            // Specifies a repertoire of graphic characters to be used
            // in the following text.
            //
            // Arguments:
            //   args[0]: identifier from ISO 7350 registry
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.66
            //             ISO/IEC 7350
            //             ISO/IEC 10367
            //
            // Not worth implementing.
            Command::Igs => {}
            Command::Il => self.il(sequence),
            Command::Ind => self.ind(sequence),
            // INT - interrupt
            //
            // References: ECMA-48 § 8.3.68
            Command::Int => {}
            // IRR - identify-revised-registration
            //
            // Note that the IRR comes _before_ the GnDm/GnDMm/CnD, see e.g.
            // ISO-IR 124, whose C1 designation sequence is ESC 2/6 4/0 ESC 2/2 4/2,
            // i.e. IRR '@', C1D 'B'.
            //
            // References: ECMA-35 § 14.5
            //
            // Probably not worth implementing.
            Command::Irr => {}
            // IS1 - information separator 1 / unit separator (US)
            //
            // References: ECMA-48 § 8.3.69, § 8.2.10
            Command::Is1 => {}
            // IS2 - information separator 2 / record separator (RS)
            //
            // References: ECMA-48 § 8.3.70, § 8.2.10
            Command::Is2 => {}
            // IS3 - information separator 3 / group separator (GS)
            //
            // References: ECMA-48 § 8.3.71, § 8.2.10
            Command::Is3 => {}
            // IS4 - information separator 4 / file separator (FS)
            //
            // References: ECMA-48 § 8.3.72, § 8.2.10
            Command::Is4 => {}
            // JFY - justify
            //
            // References: ECMA-48 § 8.3.73
            //
            // Probably not worth implementing.
            Command::Jfy => {}
            Command::KittyKeyboardPop => self.kitty_keyboard_pop(sequence),
            Command::KittyKeyboardPush => self.kitty_keyboard_push(sequence),
            Command::KittyKeyboardQuery => self.kitty_keyboard_query(sequence),
            Command::KittyKeyboardSet => self.kitty_keyboard_set(sequence),
            Command::Lf => self.lf(sequence),
            Command::Ls0 => self.ls0(sequence),
            Command::Ls1 => self.ls1(sequence),
            Command::Ls1r => self.ls1r(sequence),
            Command::Ls2 => self.ls2(sequence),
            Command::Ls2r => self.ls2r(sequence),
            Command::Ls3 => self.ls3(sequence),
            Command::Ls3r => self.ls3r(sequence),
            // MC_DEC - media-copy-dec
            //
            // References: VT525
            //
            // Probably not worth implementing.
            Command::McDec => {}
            // MC_ECMA - media-copy-ecma
            //
            // References: ECMA-48 § 8.3.82
            //             VT525
            //
            // Probably not worth implementing.
            Command::McEcma => {}
            // MINTTY_PROGRESS: not among VTE 0.80.1's handlers; it does nothing.
            Command::MinttyProgress => {}
            // MINTTY_SD: not among VTE 0.80.1's handlers; it does nothing.
            Command::MinttySd => {}
            // MW - message waiting
            //
            // References: ECMA-48 § 8.3.83
            //
            // Not worth implementing.
            Command::Mw => {}
            // NAK - negative acknowledge
            //
            // References: ECMA-48 § 8.3.84
            //             ECMA-16 § 3.1.8
            //
            // Not worth implementing.
            Command::Nak => {}
            // BPH - no break permitted here
            //
            // References: ECMA-48 § 8.3.85
            //
            // Not worth implementing.
            Command::Nbh => {}
            Command::Nel => self.nel(sequence),
            // NP - next-page
            // Move cursor to home on the next page (presentation).
            // (Ignored if there is only one page.)
            //
            // Arguments:
            //   args[0]: number of pages to move forward
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.87
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Np => {}
            // NUL - nothing
            //
            // References: ECMA-48 § 8.3.88
            Command::Nul => {}
            Command::Osc => self.osc(sequence),
            // PEC - presentation expand or contract
            //
            // References: ECMA-48 § 8.3.90
            //
            // Not applicable in VTE.
            Command::Pec => {}
            // PFS - page format selection
            //
            // References: ECMA-48 § 8.3.91
            //
            // Not applicable in VTE.
            Command::Pfs => {}
            // PLD - partial line forward
            //
            // References: ECMA-48 § 8.3.92
            //
            // Could use this to implement subscript text.
            Command::Pld => {}
            // PLU - partial line backward
            //
            // References: ECMA-48 § 8.3.93
            //
            // Could use this to implement superscript text.
            Command::Plu => {}
            // PP - preceding page
            // Move cursor to home on the previous page (presentation).
            // (Ignored if there is only one page.)
            //
            // Arguments:
            //   args[0]: number of pages to move backward
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.95
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Pp => {}
            // PPA - page position absolute
            // Move the cursor to the current position on the specified page
            // (data).
            // (Ignored if there is only one page.)
            //
            // Arguments:
            //   args[0]: absolute page number
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.96
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Ppa => {}
            // PPB - page position backward
            // Move the cursor to the current position on a preceding page (data).
            // (Ignored if there is only one page.)
            //
            // Arguments:
            //   args[0]: number of pages to move backward
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.97
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Ppb => {}
            // PPR - page position foward
            // Move the cursor to the current position on a following page (data).
            // (Ignored if there is only one page.)
            //
            // Arguments:
            //   args[0]: number of pages to move forward
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.98
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Ppr => {}
            // PTX - parallel texts
            //
            // Arguments:
            //   args[0]: mode
            //     0 = End of parallel texts
            //     1 = Start of a string of principal parallel text
            //     2 = Start of a string of supplementary parallel text
            //     3 = Start of a string of supplementary japanese
            //         phonetic annotations
            //     4 = Start of a string of supplementary chinese
            //         phonetic annotations
            //     5 = Start of a string of supplementary phonetic
            //        annotations
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.99
            //             VT525
            //
            // Since VTE only has one page, this is ignored.
            Command::Ptx => {}
            // PU1 - private use 1
            //
            // References: ECMA-48 § 8.3.100
            //
            // Not worth implementing.
            Command::Pu1 => {}
            // PU1 - private use 2
            //
            // References: ECMA-48 § 8.3.101
            //
            // Not worth implementing.
            Command::Pu2 => {}
            // QUAD - quad
            //
            // References: ECMA-48 § 8.3.102
            //
            // Probably not worth implementing.
            Command::Quad => {}
            Command::Rep => self.rep(sequence),
            Command::Ri => self.ri(sequence),
            Command::Ris => self.ris(sequence),
            // RLOGIN_MML - RLogin music markup language
            // Music macro language and Midi file support.
            //
            // The music macro language appears to be (a variant of,
            // or based on) the Microsoft and/or Tandy BASIC MML, see
            // [http://www.vgmpf.com/Wiki/index.php?title=Microsoft_BASIC_MML]
            // and
            // [http://www.vgmpf.com/Wiki/index.php?title=Tandy_BASIC_MML].
            // for more information on them, and the RLogin source code; as
            // well as [http://nanno.dip.jp/softlib/man/rlogin/ctrlcode.html#DCS]
            // for this escape sequence's parameters.
            //
            // Probably not worth implementing.
            //
            // References: RLogin
            Command::RloginMml => {}
            Command::RmDec => self.rm_dec(sequence),
            Command::RmEcma => self.rm_ecma(sequence),
            // RM_HP - set mode hp
            // This is the same as RM_ECMA but for HP private modes.
            //
            // See SM_HP for information about known modes.
            //
            // Defaults: none
            //
            // References: HP 2397A
            Command::RmHp => {}
            // SACS - set additional character separation
            //
            // Arguments:
            //   args[0]: spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.107
            //
            // Not applicable in VTE.
            Command::Sacs => {}
            // SAPV - select alternative presentation variants
            // Set variants for the presentation of following text.
            //
            // Arguments:
            //   args[0]: type
            //     0 = default presentation; cancels the previous SAPV
            //     ...
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.108
            Command::Sapv => {}
            // SCO - select character orientation
            // Set the rotation for the presentation of following text.
            // (positive orientation).
            //
            // Arguments:
            //   args[0]: orientation 0…7 specifying a multiple of 45°
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.110
            Command::Sco => {}
            Command::Scorc => self.scorc(sequence),
            Command::Scosc => self.scosc(sequence),
            Command::Scp => self.scp(sequence),
            // SCS - set character spacing
            //
            // Arguments:
            //   args[0]: spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.112
            Command::Scs => {}
            Command::Sd => self.sd(sequence),
            // SDS - start directed string
            //
            // Arguments:
            //   args[0]: direction
            //     0 = End of directed string
            //     1 = Start of LTR string
            //     2 = Start of RTL string
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.114
            Command::Sds => {}
            Command::SdOrXtermIhmt => self.sd_or_xterm_ihmt(sequence),
            // SEE - select editing extent
            //
            // Arguments:
            //   args[0]: extent
            //     0 = ...
            //     1 = ...
            //     2 = ...
            //     3 = ...
            //     4 = ...
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.115
            Command::See => {}
            // SEF - sheet eject and feed
            //
            // Arguments:
            //   args[0]:
            //   args[1]:
            //
            // Defaults:
            //   args[0]: 0
            //   args[1]: 0
            //
            // References: ECMA-48 § 8.3.116
            //
            // Probably not worth implementing.
            Command::Sef => {}
            Command::Sgr => self.sgr(sequence),
            // SHS - select character spacing
            //
            // Arguments:
            //   args[0]: spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.118
            //
            // Not applicable in VTE.
            Command::Shs => {}
            // SIMD - select implicit movement direction
            //
            // Arguments:
            //   args[0]: direction
            //     0 = character progression
            //     1 = opposite of character progression
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.120
            Command::Simd => {}
            Command::Sl => self.sl(sequence),
            // SLH - set line home
            //
            // Arguments:
            //   args[0]: position in the active line
            //
            // Defaults:
            //   args[0]: no default
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.122
            //             Terminal-wg/bidi
            Command::Slh => {}
            // SLL - set line limit
            //
            // Arguments:
            //   args[0]: position in the active line
            //
            // Defaults:
            //   args[0]: no default
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.123
            //             Terminal-wg/bidi
            Command::Sll => {}
            // SLS - set line spacing
            //
            // Arguments:
            //   args[0]: spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.124
            //
            // Not applicable in VTE.
            Command::Sls => {}
            Command::SmDec => self.sm_dec(sequence),
            Command::SmEcma => self.sm_ecma(sequence),
            // SM_HP - set mode hp
            // This is the same as SM_ECMA but for HP private modes.
            //
            // Known modes:
            //   1: multipage mode
            //      If reset, the terminal only has one page of 24 lines of display memory
            //      Default: reset
            //   2: memory lock
            //      Default: reset
            //
            // Defaults: none
            //
            // References: HP 2397A
            Command::SmHp => {}
            // SOH - start of heading
            //
            // References: ECMA-48 § 8.3.127
            //             ECMA-16 § 3.1.1
            Command::Soh => {}
            // SPA - start of protected area
            // Marks the start of an area of positions (presentation)
            // that are protected; the end of the area will be
            // marked by EPA.
            //
            // The contents of the area will be protected against
            // alteration, transfer (depending on the GATM setting),
            // and erasure (depending on the ERM setting).
            //
            // References: ECMA-48 § 8.3.129
            Command::Spa => {}
            Command::Spd => self.spd(sequence),
            // SPH - set page home
            //
            // Arguments:
            //   args[0]: position in the active page
            //
            // Defaults:
            //   args[0]: no default
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.131
            //             Terminal-wg/bidi
            Command::Sph => {}
            // SPI - spacing increment
            // Set line and character spacing for following text.
            //
            // Arguments:
            //   args[0]: line spacing (in the unit set by SSU)
            //   args[0]: character spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: no default
            //   args[1]: no default
            //
            // References: ECMA-48 § 8.3.132
            Command::Spi => {}
            // SPL - set page limit
            //
            // Arguments:
            //   args[0]: line position in the active page
            //
            // Defaults:
            //   args[0]: no default
            //
            // Depending on DCSM, this function works on the presentation
            // or data position. Terminal-wg/bidi forces DCSM to DATA.
            //
            // References: ECMA-48 § 8.3.133
            //             Terminal-wg/bidi
            Command::Spl => {}
            // SPQR - select print quality and rapidity
            //
            // Arguments:
            //   args[0]:
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.134
            Command::Spqr => {}
            Command::Sr => self.sr(sequence),
            // SRCS - set reduced character separation
            //
            // Arguments:
            //   args[0]: spacing (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.136
            //
            // Not applicable in VTE.
            Command::Srcs => {}
            // SRS - start reversed string
            //
            // Arguments:
            //   args[0]: direction
            //     0 = End of reversed string
            //     1 = Start of reversed string
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.137
            Command::Srs => {}
            Command::Ss2 => self.ss2(sequence),
            Command::Ss3 => self.ss3(sequence),
            // SSA - start of selected area
            // Marks the start of an area of positions (presentation)
            // that are selected for transfer; the end of the area will
            // be marked by ESA.
            //
            // What will actually be transmitted depends on the setting
            // of the GATM mode, and areas set by the DAQ and SPA/EPA
            // functions.
            //
            // References: ECMA-48 § 8.3.138
            Command::Ssa => {}
            // SSU - set size unit
            //
            // Arguments:
            //   args[0]: unit
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.139
            Command::Ssu => {}
            // SSW - set space width
            //
            // Arguments:
            //   args[0]: width (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.140
            Command::Ssw => {}
            // ST - string-terminator
            // The string-terminator is usually part of control-sequences and
            // handled by the parser. In all other situations it is silently
            // ignored.
            //
            // References: ECMA-48 § 8.3.143
            Command::St => {}
            // STAB - selective tabulation
            //
            // Arguments:
            //   args[0]:
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.144
            //             ITU-T Rec. T.416 (Open Document Architecture)
            Command::Stab => {}
            // STS - set transmit state
            //
            // References: ECMA-48 § 8.3.145
            //
            // Not worth implementing.
            Command::Sts => {}
            // STX - start of text
            //
            // References: ECMA-48 § 8.3.146
            //             ECMA-16 § 3.1.2
            //
            // Not worth implementing.
            Command::Stx => {}
            Command::Su => self.su(sequence),
            Command::Sub => self.sub(sequence),
            // SVS - select line spacing
            //
            // Arguments:
            //   args[0]: spacing
            //     0 = ...
            //     ...
            //     9 = ...
            //
            // Defaults:
            //   args[0]: 0
            //
            // References: ECMA-48 § 8.3.149
            Command::Svs => {}
            // SYN - synchronous idle
            //
            // References: ECMA-48 § 8.3.150
            //             ECMA-16 § 3.1.9
            //
            // Not worth implementing.
            Command::Syn => {}
            // TAC - tabulation aligned centre
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.151
            Command::Tac => {}
            // TALE - tabulation aligned leading edge
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.152
            Command::Tale => {}
            // TATE - tabulation aligned trailing edge
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.153
            Command::Tate => {}
            Command::Tbc => self.tbc(sequence),
            Command::Tcc => self.tcc(sequence),
            Command::Tsr => self.tsr(sequence),
            // TSS - thin space specification
            //
            // Arguments:
            //   args[0]: width (in the unit set by SSU)
            //
            // Defaults:
            //   args[0]: no default
            //
            // References: ECMA-48 § 8.3.157
            //
            // Not applicable in VTE.
            Command::Tss => {}
            Command::Vpa => self.vpa(sequence),
            // VPB - line position backward
            // Moves the cursor up the specified number of lines on
            // the current column (data).
            //
            // Arguments:
            //   args[0]: line number
            //
            // Defaults:
            //   args[0]: 1
            //
            // References: ECMA-48 § 8.3.159
            //             VT525
            Command::Vpb => {}
            Command::Vpr => self.vpr(sequence),
            Command::Vt => self.vt(sequence),
            // VTS - line tabulation set
            // Sets a tabstop in the active line (presentation).
            //
            // References: ECMA-48 § 8.3.162
            //
            // Not worth implementing.
            Command::Vts => {}
            // WYCAA - redefine character display attribute association
            //
            // Arguments:
            //   args[0]: mode
            //
            // Defaults:
            //   args[0]: no defaults
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::Wycaa => {}
            // WYCDIR - set current character color and attributes
            // Sets the foreground and background colours used for SGR attributes.
            //
            // Arguments:
            //   args[0]: foreground colour (0…64)
            //   args[1]: background colour (0…64)
            //   args[2]: SGR attribute (0…15)
            //
            // Defaults:
            //   args[0]: default foreground colour
            //   args[1]: default background colour
            //   args[2]: default attribute (0)
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::Wycdir => {}
            // WYDHL_BH - single width double height line: bottom half
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::WydhlBh => {}
            // WYDHL_TH - single width double height line: top half
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::WydhlTh => {}
            // WYLSFNT - load soft font
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::Wylsfnt => {}
            // WYSCRATE - set smooth scroll rate
            // Selects scrolling rate if DECSCLM is set.
            //
            // Probably not worth implementing.
            //
            // References: WY370
            Command::Wyscrate => {}
            // XDGSYNC - synchronous update
            // Content received between BSU and ESU will be committed
            // atomically on ESU. This is to avoid half-drawn screen
            // content.
            // The terminal may ignore this, or apply a timeout, or
            // terminate the synchronous update prematurely for any
            // reason.
            //
            // Arguments:
            //   args[0]:
            //     1: start (begin synchronous update, BSU)
            //     2: end   (end synchronous update, ESU)
            //
            // Defaults:
            //   args[0]: no defaults
            //
            // References: https://gitlab.com/gnachman/iterm2/wikis/synchronized-updates-spec
            Command::Xdgsync => {}
            // XTERM_CHECKSUM_MODE - xterm DECRQCRA checksum mode
            // Sets how DECRQCRA calculates the area checksum.
            //
            // Arguments:
            //   args[0]: flag value composed of the following flags:
            //     1: no negation
            //     2: don't report attributes
            //     4: checksum trailing blanks
            //     8: don't checksum empty cells
            //     16: no 8-bit masking or ignoring combining characters
            //     32: no 7-bit masking
            //
            // Defaults:
            //   args[0]: 0, matching the output from VTxxx terminals
            //
            // References: XTERM 335
            //
            // Probably not worth implementing.
            Command::XtermChecksumMode => {}
            // XTERM_GETXRES - xterm get X resource
            //
            // References: XTERM 350
            //
            // Won't implement.
            Command::XtermGetxres => {}
            // XTERM_IHMT - xterm-initiate-highlight-mouse-tracking
            //
            // Probably not worth implementing.
            Command::XtermIhmt => {}
            // XTERM_MLHP - xterm-memory-lock-hp-bugfix
            //
            // This seems bogus; SM_HP 2 is the way to set the memory lock on
            // HP terminal.
            //
            // References: XTERM
            //
            // Not worth implementing.
            Command::XtermMlhp => {}
            // XTERM_MODKEYS - xterm set key modifier options
            //
            // Probably not worth implementing.
            Command::XtermModkeys => {}
            // XTERM_MUHP - xterm-memory-unlock-hp-bugfix
            //
            // This seems bogus; RM_HP 2 is the way to unset the memory lock on
            // HP terminal.
            //
            // References: XTERM
            //
            // Not worth implementing.
            Command::XtermMuhp => {}
            // XTERM_POPCOLORS: pop color palette stack
            // Restore color palette attributes previously pushed to the stack
            // with XTERM_PUSHCOLORS. If there is nothing on the
            // stack, does nothing.
            //
            // Arguments: none
            //
            // References: XTERM 357
            //
            // See vte issue 23.
            Command::XtermPopcolors => {}
            // XTERM_POPSGR: pop SGR stack
            // Restore SGR attributes previously pushed to the stack
            // with XTERM_PUSHSGR. If there is nothing on the
            // stack, does nothing.
            //
            // Arguments: none
            //
            // References: XTERM 334
            //
            // Note: The {PUSH,POP,REPORT}SGR protocol is poorly thought-out, and has
            // no real use case. See the discussion at vte issue 23.
            // Probably won't implement.
            Command::XtermPopsgr => {}
            // XTERM_PTRMODE - xterm set pointer mode
            //
            // Defaults: none
            //
            // References: XTERM
            //
            // Probably not worth implementing.
            Command::XtermPtrmode => {}
            // XTERM_PUSHSGR: push color palette stack
            // Push current color palette to the stack.
            // If the stack is full, drops the bottommost item before
            // pushing on the stack.
            //
            // If there are any arguments, they are interpreted as in SGR
            // to denote which attributes to save; if there are no arguments,
            // all attributes are saved.
            //
            // Arguments:
            //   args[0:]: the attributes
            //     0 = save all attributes
            //
            // Defaults:
            //   args[0]: 0 (save all attributes)
            //
            // References: XTERM 357
            //
            // See vte issue 23.
            Command::XtermPushcolors => {}
            // XTERM_PUSHSGR: push SGR stack
            // Push current SGR attributes to the stack.
            // If the stack is full, drops the bottommost item before
            // pushing on the stack.
            //
            // If there are any arguments, they are interpreted as in SGR
            // to denote which attributes to save; if there are no arguments,
            // all attributes are saved.
            //
            // Arguments:
            //   args[0:]: the attributes
            //     0 = save all attributes
            //
            // Defaults:
            //   args[0]: 0 (save all attributes)
            //
            // References: XTERM 334
            //
            // Note: The {PUSH,POP,REPORT}SGR protocol is poorly thought-out, and has
            // no real use case. See the discussion at vte issue 23.
            // Probably won't implement.
            Command::XtermPushsgr => {}
            // XTERM_REPORTCOLORS: report color palette on stack
            //
            // References: XTERM 357
            //
            // See vte issue 23.
            Command::XtermReportcolors => {}
            Command::XtermReportsgr => self.xterm_reportsgr(sequence),
            Command::XtermRpm => self.xterm_rpm(sequence),
            // XTERM_TQTCAP - xterm request termcap/terminfo
            //
            // Probably not worth implementing.
            Command::XtermRqtcap => {}
            // XTERM_RRV - xterm-reset-resource-value
            //
            // Probably not worth implementing.
            Command::XtermRrv => {}
            // XTERM_RTM - xterm-reset-title-mode
            //
            // Probably not worth implementing.
            Command::XtermRtm => {}
            Command::XtermShiftescape => self.xterm_shiftescape(sequence),
            Command::XtermSmgraphics => self.xterm_smgraphics(sequence),
            Command::XtermSpm => self.xterm_spm(sequence),
            // XTERM_STCAP - xterm set termcap/terminfo
            //
            // Probably not worth implementing.
            Command::XtermStcap => {}
            // XTERM_STM - xterm-set-title-mode
            //
            // Probably not worth implementing.
            Command::XtermStm => {}
            Command::XtermVersion => self.xterm_version(sequence),
            Command::XtermWm => self.xterm_wm(sequence),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DEFAULT_SIZE, Terminal};
    use crate::parser::{Command, Parser, Sequence};

    /// The last sequence `text` completes, as the parser reads it.
    fn parsed(text: &str) -> Sequence {
        let mut parser = Parser::new();
        for character in text.chars() {
            parser.feed(character);
        }
        parser.sequence().clone()
    }

    /// A new terminal of 80 columns and 24 rows that carried out the
    /// sequence `text` reads as, coded for `command`.
    fn dispatched(text: &str, command: Command) -> Terminal {
        let mut terminal = Terminal::new(DEFAULT_SIZE, 100);
        terminal.state.dispatch(&parsed(text).coded_for(command));
        terminal
    }

    /// Verifies: REQ-TERMINAL-2. Technique: exhaustive. Oracle: invariant
    /// (the cursor on the screen whatever function is carried out with
    /// whatever sequence's parameters, final and string), the functions no
    /// sequence codes for among them (VTE 0.80.1's parser-seq.py,
    /// `_VTE_NOQ`).
    #[test]
    fn every_function_dispatched_keeps_the_cursor_on_the_screen() {
        for text in [
            "\u{1b}[1;2;3m",
            "\u{1b}[65535 q",
            "\u{1b}P1;2$qm\u{1b}\\",
            "\u{1b}]2;title\u{7}",
        ] {
            for command in Command::ALL {
                let terminal = dispatched(text, command);
                let cursor = terminal.cursor();
                assert!((0..24).contains(&cursor.row), "{command:?}: {cursor:?}");
                assert!((0..=80).contains(&cursor.col), "{command:?}: {cursor:?}");
            }
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE
    /// 0.80.1's vteseq.cc (`GRAPHIC`, `DECSLRM`, `SCOSC`, `SD`,
    /// `DECREQTPARM`) and kitty's keyboard protocol: the functions no
    /// sequence codes for alone, dispatched, do what their handlers do.
    #[test]
    fn the_functions_no_sequence_codes_for_alone_carry_out_their_handlers() {
        let terminal = dispatched("a", Command::Graphic);
        assert_eq!(terminal.text(0), "a");

        let terminal = dispatched("\u{1b}[5;10s", Command::Decslrm);
        let region = terminal.scrolling_region();
        assert_eq!((region.left(), region.right()), (4, 9));

        let mut terminal = Terminal::new(DEFAULT_SIZE, 100);
        terminal.feed(b"\x1b[6;7H");
        terminal
            .state
            .dispatch(&parsed("\u{1b}[s").coded_for(Command::Scosc));
        terminal.feed(b"\x1b[H\x1b[u");
        let cursor = terminal.cursor();
        assert_eq!((cursor.row, cursor.col), (5, 6));

        let mut terminal = Terminal::new(DEFAULT_SIZE, 100);
        terminal.feed(b"top");
        terminal
            .state
            .dispatch(&parsed("\u{1b}[2T").coded_for(Command::Sd));
        assert_eq!(terminal.text(0), "");
        assert_eq!(terminal.text(2), "top");

        let mut terminal = dispatched("\u{1b}[x", Command::Decreqtparm);
        assert_eq!(terminal.take_replies(), b"\x1b[2;1;1;120;120;1;0x");

        let mut terminal = dispatched("\u{1b}[?u", Command::KittyKeyboardQuery);
        assert_eq!(terminal.take_replies(), b"\x1b[?0u");
    }
}

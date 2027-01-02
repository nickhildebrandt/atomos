// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/cell.hh, src/attr.hh, src/color-triple.hh,
// src/vtedefines.hh), by Christian Persch, Egmont Koblinger and the other
// authors VTE names, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/attr.hh`, `src/cell.hh`, `src/color-triple.hh`,
//! `src/vtedefines.hh`; translated into Rust, packed as VTE packs it into
//! 20 bytes.
//!
//! A cell of the screen: its character and its attributes, packed as VTE
//! packs them into 20 bytes.
//!
//! The colours of a cell are VTE's encoded values:
//! - 0 to 255: an index into the palette (SGR 38;5 and 48;5);
//! - 256 to 262: the special colours, the default foreground and background
//!   among them ([`DEFAULT_FOREGROUND`], [`DEFAULT_BACKGROUND`]);
//! - 512 to 527: a colour of the legacy sets (SGR 30 to 37, 40 to 47, 90 to
//!   97, 100 to 107), resolved to a palette index when drawn, bold taken
//!   into account;
//! - from 2^24: a direct colour (SGR 38;2), eight bits each of red, green
//!   and blue; for the decoration colour, four, five and four bits from
//!   2^13.

/// The default foreground colour.
pub const DEFAULT_FOREGROUND: u32 = 256;
/// The default background colour.
pub const DEFAULT_BACKGROUND: u32 = 257;
/// The colour of bold text.
pub const BOLD_FOREGROUND: u32 = 258;
/// The foreground of highlighted (selected) text.
pub const HIGHLIGHT_FOREGROUND: u32 = 259;
/// The background of highlighted (selected) text.
pub const HIGHLIGHT_BACKGROUND: u32 = 260;
/// The background of the cursor.
pub const CURSOR_BACKGROUND: u32 = 261;
/// The foreground of the cursor.
pub const CURSOR_FOREGROUND: u32 = 262;
/// How many colours the palette holds: 256 indexed and the special ones.
pub const PALETTE_SIZE: usize = 263;
/// Where the legacy colours begin.
pub const LEGACY_COLOURS_OFFSET: u32 = 1 << 9;
/// How many colours a legacy set holds, normal or bright.
pub const LEGACY_COLOUR_SET_SIZE: u32 = 8;
/// Where the bright colours of the legacy set begin within it.
pub const COLOUR_BRIGHT_OFFSET: u32 = 8;

/// A direct colour of `red`, `green` and `blue` kept to `red_bits`,
/// `green_bits` and `blue_bits` bits (VTE's `VTE_RGB_COLOR`).
#[must_use]
pub const fn rgb_colour(
    red_bits: u32,
    green_bits: u32,
    blue_bits: u32,
    red: u8,
    green: u8,
    blue: u8,
) -> u32 {
    let flag = 1 << (red_bits + green_bits + blue_bits);
    let red = ((red as u32) >> (8 - red_bits)) & ((1 << red_bits) - 1);
    let green = ((green as u32) >> (8 - green_bits)) & ((1 << green_bits) - 1);
    let blue = ((blue as u32) >> (8 - blue_bits)) & ((1 << blue_bits) - 1);
    flag | (red << (green_bits + blue_bits)) | (green << blue_bits) | blue
}

/// The direct colour of a foreground or background: eight bits each.
#[must_use]
pub const fn rgb_colour_8(red: u8, green: u8, blue: u8) -> u32 {
    rgb_colour(8, 8, 8, red, green, blue)
}

/// Shift and width of a field of [`Attributes::bits`].
macro_rules! field {
    ($shift:ident, $bits:ident, $mask:ident, $at:expr, $width:expr) => {
        const $shift: u32 = $at;
        const $bits: u32 = $width;
        pub(crate) const $mask: u32 = ((1 << $bits) - 1) << $shift;
    };
}

field!(COLUMNS_SHIFT, COLUMNS_BITS, COLUMNS_MASK, 0, 4);
field!(
    FRAGMENT_SHIFT,
    FRAGMENT_BITS,
    FRAGMENT_MASK,
    COLUMNS_SHIFT + COLUMNS_BITS,
    1
);
field!(
    BOLD_SHIFT,
    BOLD_BITS,
    BOLD_MASK,
    FRAGMENT_SHIFT + FRAGMENT_BITS,
    1
);
field!(
    ITALIC_SHIFT,
    ITALIC_BITS,
    ITALIC_MASK,
    BOLD_SHIFT + BOLD_BITS,
    1
);
field!(
    UNDERLINE_SHIFT,
    UNDERLINE_BITS,
    UNDERLINE_MASK,
    ITALIC_SHIFT + ITALIC_BITS,
    3
);
field!(
    STRIKETHROUGH_SHIFT,
    STRIKETHROUGH_BITS,
    STRIKETHROUGH_MASK,
    UNDERLINE_SHIFT + UNDERLINE_BITS,
    1
);
field!(
    OVERLINE_SHIFT,
    OVERLINE_BITS,
    OVERLINE_MASK,
    STRIKETHROUGH_SHIFT + STRIKETHROUGH_BITS,
    1
);
field!(
    REVERSE_SHIFT,
    REVERSE_BITS,
    REVERSE_MASK,
    OVERLINE_SHIFT + OVERLINE_BITS,
    1
);
field!(
    BLINK_SHIFT,
    BLINK_BITS,
    BLINK_MASK,
    REVERSE_SHIFT + REVERSE_BITS,
    1
);
field!(DIM_SHIFT, DIM_BITS, DIM_MASK, BLINK_SHIFT + BLINK_BITS, 1);
field!(
    INVISIBLE_SHIFT,
    INVISIBLE_BITS,
    INVISIBLE_MASK,
    DIM_SHIFT + DIM_BITS,
    1
);
field!(
    SHELL_INTEGRATION_SHIFT,
    SHELL_INTEGRATION_BITS,
    SHELL_INTEGRATION_MASK,
    INVISIBLE_SHIFT + INVISIBLE_BITS,
    2
);

/// The attributes SGR sets, but faint (VTE's `VTE_ATTR_ALL_MASK`).
pub const ALL_MASK: u32 = BOLD_MASK
    | ITALIC_MASK
    | UNDERLINE_MASK
    | STRIKETHROUGH_MASK
    | OVERLINE_MASK
    | REVERSE_MASK
    | BLINK_MASK
    | INVISIBLE_MASK;
/// Every attribute SGR sets (VTE's `VTE_ATTR_ALL_SGR_MASK`).
pub const ALL_SGR_MASK: u32 = ALL_MASK | DIM_MASK;

/// The widest a tab is kept as one cell (VTE's `VTE_TAB_WIDTH_MAX`).
pub const TAB_WIDTH_MAX: u32 = (1 << COLUMNS_BITS) - 1;

/// The bits of the foreground and background in the colour triple.
const COLOUR_RGB_8: u64 = (1 << 25) - 1;
/// The bits of the decoration colour in the colour triple.
const COLOUR_RGB_454: u64 = (1 << 14) - 1;
/// Where the background stands in the colour triple.
const BACK_SHIFT: u32 = 25;
/// Where the decoration colour stands in the colour triple.
const DECO_SHIFT: u32 = 50;

/// What OSC 133 says a cell belongs to (VTE's `ShellIntegrationMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellIntegration {
    /// A command's output, the default (OSC 133;C).
    Output,
    /// The shell's prompt (OSC 133;A).
    Prompt,
    /// The command the person typed (OSC 133;B).
    Command,
}

impl ShellIntegration {
    /// The mode of its two bits.
    const fn from_bits(bits: u32) -> Self {
        match bits {
            1 => Self::Prompt,
            2 => Self::Command,
            _ => Self::Output,
        }
    }

    /// The two bits of the mode.
    const fn bits(self) -> u32 {
        match self {
            Self::Output => 0,
            Self::Prompt => 1,
            Self::Command => 2,
        }
    }
}

/// The attributes of a cell (VTE's `VteCellAttr`): 16 bytes, the colours
/// kept as two halves so that the cell needs no alignment beyond four
/// bytes and stays VTE's 20.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes {
    /// The packed flags and small values.
    bits: u32,
    /// The colour triple's low half.
    colours_low: u32,
    /// The colour triple's high half.
    colours_high: u32,
    /// The hyperlink the cell belongs to, an index into the screen's
    /// table; 0 for none. The crate's own: a shown cell names its
    /// hyperlink by a [`crate::shown::HyperlinkId`].
    pub(crate) hyperlink: u32,
}

impl Default for Attributes {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An accessor pair of a one-bit attribute.
macro_rules! flag {
    ($(#[$doc:meta])* $get:ident, $set:ident, $mask:ident) => {
        $(#[$doc])*
        #[must_use]
        pub const fn $get(&self) -> bool {
            self.bits & $mask != 0
        }

        /// Sets or clears the attribute.
        pub const fn $set(&mut self, value: bool) {
            if value {
                self.bits |= $mask;
            } else {
                self.bits &= !$mask;
            }
        }
    };
}

impl Attributes {
    /// One column, the default colours, no hyperlink (VTE's `basic_cell`).
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the triple split into its two halves"
    )]
    pub const DEFAULT: Self = {
        let colours = (DEFAULT_FOREGROUND as u64)
            | ((DEFAULT_BACKGROUND as u64) << BACK_SHIFT)
            | ((DEFAULT_FOREGROUND as u64) << DECO_SHIFT);
        Self {
            bits: 1 << COLUMNS_SHIFT,
            colours_low: colours as u32,
            colours_high: (colours >> 32) as u32,
            hyperlink: 0,
        }
    };

    /// The attributes of the packed flags `bits` and the colour triple
    /// `colours`, with no hyperlink: what a ring's history keeps of a cell
    /// (VTE's `VteStreamCellAttr`, which `_attrcpy` copies to and from).
    /// No fragment: the history keeps the head of a wide character alone,
    /// so a fragment bit is taken for none.
    pub(crate) const fn from_stored(bits: u32, colours: u64) -> Self {
        let mut attributes = Self {
            bits: bits & !FRAGMENT_MASK,
            colours_low: 0,
            colours_high: 0,
            hyperlink: 0,
        };
        attributes.set_colours(colours);
        attributes
    }

    /// The packed flags.
    #[must_use]
    pub const fn bits(&self) -> u32 {
        self.bits
    }

    /// Whether any attribute of `mask` is set.
    #[must_use]
    pub const fn has_any(&self, mask: u32) -> bool {
        self.bits & mask != 0
    }

    /// Clears the attributes of `mask`.
    pub const fn unset(&mut self, mask: u32) {
        self.bits &= !mask;
    }

    /// The colour triple.
    #[must_use]
    pub const fn colours(&self) -> u64 {
        (self.colours_low as u64) | ((self.colours_high as u64) << 32)
    }

    /// Sets the colour triple.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the triple split into its two halves"
    )]
    pub(crate) const fn set_colours(&mut self, colours: u64) {
        self.colours_low = colours as u32;
        self.colours_high = (colours >> 32) as u32;
    }

    /// Copies the colours of `other`.
    pub const fn copy_colours(&mut self, other: &Self) {
        self.colours_low = other.colours_low;
        self.colours_high = other.colours_high;
    }

    /// The foreground colour.
    #[must_use]
    pub const fn fore(&self) -> u32 {
        (self.colours() & COLOUR_RGB_8) as u32
    }

    /// The background colour.
    #[must_use]
    pub const fn back(&self) -> u32 {
        ((self.colours() >> BACK_SHIFT) & COLOUR_RGB_8) as u32
    }

    /// The decoration (underline) colour.
    #[must_use]
    pub const fn deco(&self) -> u32 {
        ((self.colours() >> DECO_SHIFT) & COLOUR_RGB_454) as u32
    }

    /// Sets the foreground colour.
    pub const fn set_fore(&mut self, colour: u32) {
        let colours = (self.colours() & !COLOUR_RGB_8) | ((colour as u64) & COLOUR_RGB_8);
        self.set_colours(colours);
    }

    /// Sets the background colour.
    pub const fn set_back(&mut self, colour: u32) {
        let mask = COLOUR_RGB_8 << BACK_SHIFT;
        let colours = (self.colours() & !mask) | (((colour as u64) << BACK_SHIFT) & mask);
        self.set_colours(colours);
    }

    /// Sets the decoration colour.
    pub const fn set_deco(&mut self, colour: u32) {
        let mask = COLOUR_RGB_454 << DECO_SHIFT;
        let colours = (self.colours() & !mask) | (((colour as u64) << DECO_SHIFT) & mask);
        self.set_colours(colours);
    }

    /// The columns the cell's character takes; 0 to [`TAB_WIDTH_MAX`].
    #[must_use]
    pub const fn columns(&self) -> u32 {
        (self.bits & COLUMNS_MASK) >> COLUMNS_SHIFT
    }

    /// Sets the columns, kept to [`TAB_WIDTH_MAX`].
    pub const fn set_columns(&mut self, columns: u32) {
        let columns = if columns > TAB_WIDTH_MAX {
            TAB_WIDTH_MAX
        } else {
            columns
        };
        self.bits = (self.bits & !COLUMNS_MASK) | (columns << COLUMNS_SHIFT);
    }

    /// The underline: 0 none, 1 single, 2 double, 3 curly, 4 dotted, 5
    /// dashed.
    #[must_use]
    pub const fn underline(&self) -> u32 {
        (self.bits & UNDERLINE_MASK) >> UNDERLINE_SHIFT
    }

    /// Sets the underline, kept to its three bits.
    pub const fn set_underline(&mut self, underline: u32) {
        self.bits =
            (self.bits & !UNDERLINE_MASK) | ((underline << UNDERLINE_SHIFT) & UNDERLINE_MASK);
    }

    /// What OSC 133 says the cell belongs to.
    #[must_use]
    pub const fn shell_integration(&self) -> ShellIntegration {
        ShellIntegration::from_bits((self.bits & SHELL_INTEGRATION_MASK) >> SHELL_INTEGRATION_SHIFT)
    }

    /// Sets what the cell belongs to.
    pub const fn set_shell_integration(&mut self, mode: ShellIntegration) {
        self.bits =
            (self.bits & !SHELL_INTEGRATION_MASK) | (mode.bits() << SHELL_INTEGRATION_SHIFT);
    }

    flag!(
        /// Whether the cell continues the wide character to its left.
        fragment,
        set_fragment,
        FRAGMENT_MASK
    );
    flag!(
        /// Bold (SGR 1).
        bold,
        set_bold,
        BOLD_MASK
    );
    flag!(
        /// Italic (SGR 3).
        italic,
        set_italic,
        ITALIC_MASK
    );
    flag!(
        /// Struck through (SGR 9).
        strikethrough,
        set_strikethrough,
        STRIKETHROUGH_MASK
    );
    flag!(
        /// Overlined (SGR 53).
        overline,
        set_overline,
        OVERLINE_MASK
    );
    flag!(
        /// Reverse video (SGR 7).
        reverse,
        set_reverse,
        REVERSE_MASK
    );
    flag!(
        /// Blinking (SGR 5).
        blink,
        set_blink,
        BLINK_MASK
    );
    flag!(
        /// Faint (SGR 2).
        dim,
        set_dim,
        DIM_MASK
    );
    flag!(
        /// Invisible (SGR 8).
        invisible,
        set_invisible,
        INVISIBLE_MASK
    );

    /// Resets every attribute SGR 0 resets and the colours.
    pub const fn reset_sgr_attributes(&mut self) {
        self.bits &= !ALL_SGR_MASK;
        self.set_colours(Self::DEFAULT.colours());
    }

    /// Toggles the attributes of `mask` (DECRARA's reversal).
    pub const fn toggle(&mut self, mask: u32) {
        self.bits ^= mask;
    }
}

/// A cell (VTE's `VteCell`): its character, or a cluster's index
/// ([`crate::cluster`]), and its attributes. 20 bytes.
///
/// Its value means something only to its terminal, and stays the crate's:
/// a cell as a view draws it is a [`crate::shown::ShownCell`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the value, a character or an index into the terminal's clusters, is the crate's own; the attributes keep their layout behind methods"
)]
pub struct Cell {
    /// The character, 0 for none, or a cluster's index.
    pub(crate) c: u32,
    /// The attributes.
    pub attr: Attributes,
}

impl Cell {
    /// An empty cell of the default attributes (VTE's `basic_cell`).
    pub const BASIC: Self = Self {
        c: 0,
        attr: Attributes::DEFAULT,
    };
}

#[cfg(test)]
mod tests {
    use super::{
        ALL_SGR_MASK, Attributes, Cell, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, ShellIntegration,
        TAB_WIDTH_MAX, rgb_colour, rgb_colour_8,
    };

    /// Verifies: REQ-TERMINAL-4. Technique: specification. Oracle: VTE 0.80.1's
    /// static assertions (cell.hh:238, :276).
    #[test]
    fn a_cell_takes_twenty_bytes_as_vte_s() {
        assert_eq!(size_of::<Attributes>(), 16);
        assert_eq!(size_of::<Cell>(), 20);
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// attr.hh and color-triple.hh layouts.
    #[test]
    fn each_attribute_and_colour_is_set_apart_from_the_others() {
        let mut attributes = Attributes::DEFAULT;
        assert_eq!(attributes.columns(), 1);
        assert_eq!(attributes.fore(), DEFAULT_FOREGROUND);
        assert_eq!(attributes.back(), DEFAULT_BACKGROUND);
        assert_eq!(attributes.deco(), DEFAULT_FOREGROUND);
        attributes.set_bold(true);
        attributes.set_underline(3);
        attributes.set_fore(rgb_colour_8(1, 2, 3));
        attributes.set_back(5);
        attributes.set_deco(rgb_colour(4, 5, 4, 0xff, 0xff, 0xff));
        attributes.set_shell_integration(ShellIntegration::Command);
        attributes.set_columns(20);
        assert!(attributes.bold() && !attributes.italic());
        assert_eq!(attributes.underline(), 3);
        assert_eq!(attributes.fore(), (1 << 24) | 0x01_0203);
        assert_eq!(attributes.back(), 5);
        assert_eq!(attributes.deco(), (1 << 13) | 0x1fff);
        assert_eq!(attributes.shell_integration(), ShellIntegration::Command);
        assert_eq!(attributes.columns(), TAB_WIDTH_MAX);
        assert!(attributes.has_any(ALL_SGR_MASK));
        attributes.reset_sgr_attributes();
        assert!(!attributes.bold());
        assert_eq!(attributes.underline(), 0);
        assert_eq!(attributes.fore(), DEFAULT_FOREGROUND);
        assert_eq!(attributes.shell_integration(), ShellIntegration::Command);
        assert_eq!(attributes.bits() & ALL_SGR_MASK, 0);
        assert!(!attributes.has_any(ALL_SGR_MASK));
    }
}

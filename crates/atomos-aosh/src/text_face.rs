// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/text_face.rs`; its names by atomos's rules, its
//! option reading split out and its tests split by concern.
//!
//! A text face -- the colours and styles a stretch of text is drawn in --
//! and the one reader of the options that name it, which `set_color` and
//! every colour variable (`fish_color_*`, `fish_pager_color_*`) share. A
//! module of its own because the builtin, the highlighter and the terminal's
//! writer all speak in faces, and none of them owns the others.

use atomos_aosh_color::Color;
use atomos_aosh_wgetopt::{ArgType, WGetopter, WOption, wopt};

use crate::prelude::*;
use crate::terminal::{self, colour_support};

/// A style the terminal switches on (with its kind), off, or leaves as it
/// is: italics, reverse, strikethrough and the underline are each switched
/// off by a sequence of their own, so a face may leave them alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ResettableStyle<T = ()>
where
    T: Copy + std::fmt::Debug,
{
    /// Left as the terminal has it.
    #[default]
    Unchanged,
    /// Switched off.
    Off,
    /// Switched on, of the kind given.
    On(T),
}

impl<T> ResettableStyle<T>
where
    T: Copy + std::fmt::Debug,
{
    /// The style `other` sets, or this one where `other` leaves the style
    /// unchanged: a face laid over another.
    #[must_use]
    pub(crate) fn union_prefer_right(self, other: Self) -> Self {
        if matches!(other, Self::Unchanged) {
            self
        } else {
            other
        }
    }

    /// This style where `other` leaves the style unchanged, and unchanged
    /// where `other` sets it: what of this face `other` does not say.
    #[must_use]
    pub(crate) fn difference_prefer_empty(self, other: Self) -> Self {
        if matches!(other, Self::Unchanged) {
            self
        } else {
            Self::Unchanged
        }
    }
}

/// The kinds of underline `set_color --underline=STYLE` names, each written
/// as `CSI 4:<n> m` (doc_src/terminal-compatibility.rst).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnderlineStyle {
    /// One straight line, `single` (`CSI 4 m`).
    Single,
    /// Two lines, `double` (`CSI 4:2 m`).
    Double,
    /// A wavy line, `curly` (`CSI 4:3 m`).
    Curly,
    /// A dotted line, `dotted` (`CSI 4:4 m`).
    Dotted,
    /// A dashed line, `dashed` (`CSI 4:5 m`).
    Dashed,
}

/// The styles of a face, apart from its colours: a record each part of the
/// Shell fills and reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TextStyling {
    /// Bold; only a reset of every attribute switches it off.
    pub(crate) bold: bool,
    /// The underline and its kind.
    pub(crate) underline_style: ResettableStyle<UnderlineStyle>,
    /// Italics.
    pub(crate) italics: ResettableStyle,
    /// Dim; only a reset of every attribute switches it off.
    pub(crate) dim: bool,
    /// Reverse video: foreground and background swapped.
    pub(crate) reverse: ResettableStyle,
    /// Strikethrough.
    pub(crate) strikethrough: ResettableStyle,
}

impl TextStyling {
    /// The styles a terminal starts with and returns to after `CSI m`:
    /// every one off.
    #[must_use]
    pub(crate) const fn terminal_default() -> Self {
        Self {
            bold: false,
            underline_style: ResettableStyle::Off,
            italics: ResettableStyle::Off,
            dim: false,
            reverse: ResettableStyle::Off,
            strikethrough: ResettableStyle::Off,
        }
    }

    /// The styles nothing has said yet: every resettable one unchanged.
    #[must_use]
    pub(crate) const fn unknown() -> Self {
        Self {
            bold: false,
            underline_style: ResettableStyle::Unchanged,
            italics: ResettableStyle::Unchanged,
            dim: false,
            reverse: ResettableStyle::Unchanged,
            strikethrough: ResettableStyle::Unchanged,
        }
    }

    /// Whether these styles say nothing: neither bold nor dim, and every
    /// resettable style unchanged.
    #[must_use]
    pub(crate) fn is_empty(self) -> bool {
        self == Self::unknown()
    }

    /// Whether every resettable style is said, on or off.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn all_set(self) -> bool {
        (self.underline_style != ResettableStyle::Unchanged)
            && (self.italics != ResettableStyle::Unchanged)
            && (self.reverse != ResettableStyle::Unchanged)
            && (self.strikethrough != ResettableStyle::Unchanged)
    }

    /// These styles with `other` laid over them: bold and dim where either
    /// has them, each resettable style as `other` says it, else as these do.
    #[must_use]
    pub(crate) fn union_prefer_right(self, other: Self) -> Self {
        Self {
            bold: self.bold || other.bold,
            underline_style: self
                .underline_style
                .union_prefer_right(other.underline_style),
            italics: self.italics.union_prefer_right(other.italics),
            dim: self.dim || other.dim,
            reverse: self.reverse.union_prefer_right(other.reverse),
            strikethrough: self.strikethrough.union_prefer_right(other.strikethrough),
        }
    }

    /// What of these styles `other` does not say: bold and dim where only
    /// these have them, each resettable style where `other` leaves it
    /// unchanged.
    #[must_use]
    pub(crate) fn difference_prefer_empty(self, other: Self) -> Self {
        Self {
            bold: self.bold && !other.bold,
            underline_style: self
                .underline_style
                .difference_prefer_empty(other.underline_style),
            italics: self.italics.difference_prefer_empty(other.italics),
            dim: self.dim && !other.dim,
            reverse: self.reverse.difference_prefer_empty(other.reverse),
            strikethrough: self
                .strikethrough
                .difference_prefer_empty(other.strikethrough),
        }
    }

    /// The underline, read by the highlighter's tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn underline_style(self) -> ResettableStyle<UnderlineStyle> {
        self.underline_style
    }

    /// Sets the underline, as the highlighter forces one onto a valid path.
    pub(crate) fn inject_underline(&mut self, underline: ResettableStyle<UnderlineStyle>) {
        self.underline_style = underline;
    }
}

/// A whole face: foreground, background and underline colour, and the
/// styles. `Color::None` leaves a colour as the terminal has it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct TextFace {
    /// The colour of the text.
    pub(crate) fg: Color,
    /// The colour behind the text.
    pub(crate) bg: Color,
    /// The colour of the underline.
    pub(crate) underline_colour: Color,
    /// The styles.
    pub(crate) style: TextStyling,
}

impl TextFace {
    /// The face a terminal starts with and returns to after `CSI m`: its
    /// default colours, every style off.
    #[must_use]
    pub(crate) const fn terminal_default() -> Self {
        Self {
            fg: Color::Normal,
            bg: Color::Normal,
            underline_colour: Color::Normal,
            style: TextStyling::terminal_default(),
        }
    }

    /// The face nothing has said yet: no colour, every resettable style
    /// unchanged.
    #[must_use]
    pub(crate) const fn unknown() -> Self {
        Self {
            fg: Color::None,
            bg: Color::None,
            underline_colour: Color::None,
            style: TextStyling::unknown(),
        }
    }

    /// The face of these colours and styles.
    #[must_use]
    pub(crate) const fn new(
        fg: Color,
        bg: Color,
        underline_colour: Color,
        style: TextStyling,
    ) -> Self {
        Self {
            fg,
            bg,
            underline_colour,
            style,
        }
    }

    /// Whether every colour and every resettable style is said.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn all_set(self) -> bool {
        !self.fg.is_none()
            && !self.bg.is_none()
            && !self.underline_colour.is_none()
            && self.style.all_set()
    }
}

/// A face as options name it: each colour only where one was named (and
/// read), and whether every attribute is reset first.
#[derive(Debug, PartialEq)]
pub(crate) struct SpecifiedTextFace {
    /// The foreground named, the best of several.
    pub(crate) fg: Option<Color>,
    /// The background named, the best of several.
    pub(crate) bg: Option<Color>,
    /// The underline colour named, the best of several.
    pub(crate) underline_colour: Option<Color>,
    /// The styles named.
    pub(crate) style: TextStyling,
    /// Whether every attribute is reset before the face is drawn (`--reset`,
    /// `normal`, or the builtin's leading `reset`).
    pub(crate) reset: bool,
}

impl Default for SpecifiedTextFace {
    fn default() -> Self {
        SpecifiedTextFace {
            fg: None,
            bg: None,
            underline_colour: None,
            style: TextStyling::unknown(),
            reset: false,
        }
    }
}

/// Reads the face a colour variable holds: `set_color`'s options and
/// foreground colours, but neither `--help` nor `--print-colors`, which a
/// variable does not offer. A colour it does not know is skipped, as a
/// variable written for a richer terminal must still draw; what is no face
/// at all is the face that changes nothing.
#[must_use]
pub(crate) fn parse_text_face(arguments: &[WString]) -> SpecifiedTextFace {
    let mut argv: Vec<&wstr> = std::iter::once(L!(""))
        .chain(arguments.iter().map(WString::as_utfstr))
        .collect();
    match parse_text_face_and_options(&mut argv, /*is_builtin=*/ false) {
        Ok(ParsedArgs::SetFace(specified_face)) => specified_face,
        // A variable offers neither --help nor --print-colors; what is no
        // face changes nothing.
        Ok(ParsedArgs::PrintHelp | ParsedArgs::PrintColours(_)) | Err(_) => {
            SpecifiedTextFace::default()
        }
    }
}

/// What `set_color --print-colors` was asked to print: the foreground
/// colours given as arguments, and the face to print them in.
#[derive(Debug, PartialEq)]
pub(crate) struct PrintColoursArgs<'argarray, 'args> {
    /// The colours to print, as given; none prints every named colour.
    pub(crate) fg_args: &'argarray [&'args wstr],
    /// The background to print them on.
    pub(crate) bg: Option<Color>,
    /// The underline colour to print them with.
    pub(crate) underline_colour: Option<Color>,
    /// The styles to print them in.
    pub(crate) style: TextStyling,
}

/// What `set_color`'s arguments ask: a face to set, its help, or a list of
/// colours.
#[derive(Debug, PartialEq)]
pub(crate) enum ParsedArgs<'argarray, 'args> {
    /// Draw what follows in this face.
    SetFace(SpecifiedTextFace),
    /// Print the builtin's help (`--help`).
    PrintHelp,
    /// Print colours (`--print-colors`).
    PrintColours(PrintColoursArgs<'argarray, 'args>),
}

/// Why `set_color`'s arguments name no face; each says what it could not
/// read, for the builtin's message.
#[derive(Debug, PartialEq)]
pub(crate) enum ParseError<'args> {
    /// An option that takes a value was given none.
    MissingOptArg,
    /// An option that takes no value was given one; the argument's index.
    UnexpectedOptArg(usize),
    /// A style's value is neither `on` nor `off`: the option and the value.
    InvalidOptArg(&'static wstr, &'args wstr),
    /// A colour the builtin does not know.
    UnknownColour(&'args wstr),
    /// An underline style other than the five and `off`.
    UnknownUnderlineStyle(&'args wstr),
    /// An option the builtin does not have; the argument's index.
    UnknownOption(usize),
    /// Foreground colours given both by `--foreground` and as arguments.
    InvalidFgArgCombination,
    /// `--foreground` given with `--print-colors`.
    InvalidFgPrintColourCombination,
}

/// `set_color`'s short options; the last two, `c` and `h`, the builtin's
/// alone.
const SHORT_OPTIONS: &wstr = L!("f:b:oi::dr::s::u::ch");

/// `set_color`'s long options; the last two, `--help` and
/// `--print-colors`, the builtin's alone.
const LONG_OPTIONS: &[WOption<'static>] = &[
    wopt(L!("foreground"), ArgType::RequiredArgument, 'f'),
    wopt(L!("background"), ArgType::RequiredArgument, 'b'),
    wopt(L!("underline-color"), ArgType::RequiredArgument, '\x02'),
    wopt(L!("bold"), ArgType::NoArgument, 'o'),
    wopt(L!("underline"), ArgType::OptionalArgument, 'u'),
    wopt(L!("italics"), ArgType::OptionalArgument, 'i'),
    wopt(L!("dim"), ArgType::NoArgument, 'd'),
    wopt(L!("reverse"), ArgType::OptionalArgument, 'r'),
    wopt(L!("strikethrough"), ArgType::OptionalArgument, 's'),
    wopt(L!("theme"), ArgType::RequiredArgument, '\x01'),
    wopt(L!("reset"), ArgType::NoArgument, '\x03'),
    wopt(L!("help"), ArgType::NoArgument, 'h'),
    wopt(L!("print-colors"), ArgType::NoArgument, 'c'),
];

/// How many options, short and long, only the builtin offers.
const BUILTIN_ONLY_OPTIONS: usize = 2;

/// Reads a resettable style's value: none or `on` switches it on, `off`
/// off; any other value is handed back for the message.
fn parse_resettable_style<'a>(w: &WGetopter<'_, 'a, '_>) -> Result<ResettableStyle, &'a wstr> {
    match w.woptarg {
        None => Ok(ResettableStyle::On(())),
        Some(arg) if arg == "on" => Ok(ResettableStyle::On(())),
        Some(arg) if arg == "off" => Ok(ResettableStyle::Off),
        Some(arg) => Err(arg),
    }
}

/// Reads an underline style's value: none is `single`.
fn parse_underline_style(arg: Option<&wstr>) -> Result<ResettableStyle<UnderlineStyle>, &wstr> {
    let arg = arg.unwrap_or(L!("single"));
    let style = match arg.to_string().as_str() {
        "single" => UnderlineStyle::Single,
        "double" => UnderlineStyle::Double,
        "curly" => UnderlineStyle::Curly,
        "dotted" => UnderlineStyle::Dotted,
        "dashed" => UnderlineStyle::Dashed,
        "off" => return Ok(ResettableStyle::Off),
        _ => return Err(arg),
    };
    Ok(ResettableStyle::On(style))
}

/// The options read so far, before the arguments that follow them.
struct OptionsRead {
    /// Whether the builtin reads them: an unknown colour is then refused.
    is_builtin: bool,
    /// The foreground colours named by `--foreground`.
    fg_colours: Vec<Color>,
    /// The background colours named.
    bg_colours: Vec<Color>,
    /// The underline colours named.
    underline_colours: Vec<Color>,
    /// The styles named.
    style: TextStyling,
    /// Whether `--print-colors` was given.
    print_colour_mode: bool,
    /// Whether `--reset` was given.
    reset: bool,
}

impl OptionsRead {
    /// Reads a colour: a colour the builtin does not know is refused, one a
    /// variable names is skipped.
    fn parse_colour<'args>(&self, name: &'args wstr) -> Result<Option<Color>, ParseError<'args>> {
        match Color::from_wstr(name) {
            colour @ Some(_) => Ok(colour),
            None if self.is_builtin => Err(ParseError::UnknownColour(name)),
            None => Ok(None),
        }
    }

    /// Reads the option `letter` the getopter returned; whether it asked
    /// for the builtin's help, which ends the reading.
    fn read_option<'args>(
        &mut self,
        letter: char,
        w: &WGetopter<'_, 'args, '_>,
    ) -> Result<bool, ParseError<'args>> {
        // An option that requires its value is given one by the getopter,
        // or reported as ':'; an empty one names no colour.
        let value = w.woptarg.unwrap_or_default();
        match letter {
            'f' => self.fg_colours.extend(self.parse_colour(value)?),
            'b' => self.bg_colours.extend(self.parse_colour(value)?),
            '\x02' => self.underline_colours.extend(self.parse_colour(value)?),
            '\x01' => (),
            '\x03' => self.reset = true,
            'h' => {
                assert!(self.is_builtin, "only the builtin offers --help");
                return Ok(true);
            }
            'o' => self.style.bold = true,
            'i' => {
                self.style.italics = parse_resettable_style(w)
                    .map_err(|why| ParseError::InvalidOptArg(L!("--italics"), why))?;
            }
            'd' => self.style.dim = true,
            'r' => {
                self.style.reverse = parse_resettable_style(w)
                    .map_err(|why| ParseError::InvalidOptArg(L!("--reverse"), why))?;
            }
            's' => {
                self.style.strikethrough = parse_resettable_style(w)
                    .map_err(|why| ParseError::InvalidOptArg(L!("--strikethrough"), why))?;
            }
            'u' => {
                self.style.underline_style =
                    parse_underline_style(w.woptarg).map_err(ParseError::UnknownUnderlineStyle)?;
            }
            'c' => {
                assert!(self.is_builtin, "only the builtin offers --print-colors");
                self.print_colour_mode = true;
            }
            ':' => return Err(ParseError::MissingOptArg),
            ';' => return Err(ParseError::UnexpectedOptArg(w.wopt_index - 1)),
            // '?' is how the getopter reports an option it does not have;
            // it returns no letter it was not given.
            _ => return Err(ParseError::UnknownOption(w.wopt_index - 1)),
        }
        Ok(false)
    }
}

/// Reads `set_color`'s arguments (`argv[0]` the command's name), or a
/// colour variable's (`is_builtin` false: no `--help`, no
/// `--print-colors`, an unknown colour skipped). Several colours of one
/// kind give the best the terminal supports ([`terminal::best_colour`]);
/// foreground colours come by `--foreground` or as the arguments after the
/// options, never both; `normal` among them resets every attribute, and
/// for the builtin a leading `reset` does so alone.
pub(crate) fn parse_text_face_and_options<'argarray, 'args>(
    argv: &'argarray mut [&'args wstr],
    is_builtin: bool,
) -> Result<ParsedArgs<'argarray, 'args>, ParseError<'args>> {
    let builtin_only = if is_builtin { 0 } else { BUILTIN_ONLY_OPTIONS };
    let short_options = &SHORT_OPTIONS[..SHORT_OPTIONS.len() - builtin_only];
    let long_options = &LONG_OPTIONS[..LONG_OPTIONS.len() - builtin_only];

    let mut read = OptionsRead {
        is_builtin,
        fg_colours: vec![],
        bg_colours: vec![],
        underline_colours: vec![],
        style: TextStyling::unknown(),
        print_colour_mode: false,
        reset: false,
    };
    let mut w = WGetopter::new(short_options, long_options, argv);
    while let Some(letter) = w.next_opt() {
        if read.read_option(letter, &w)? {
            return Ok(ParsedArgs::PrintHelp);
        }
    }

    let fg_args = &w.argv[w.wopt_index..];
    if !fg_args.is_empty() && !read.fg_colours.is_empty() {
        return Err(ParseError::InvalidFgArgCombination);
    }

    let best_colour =
        |colours: Vec<Color>| terminal::best_colour(colours.into_iter(), colour_support());
    let bg = best_colour(std::mem::take(&mut read.bg_colours));
    let underline_colour = best_colour(std::mem::take(&mut read.underline_colours));
    let style = read.style;

    if read.print_colour_mode {
        if !read.fg_colours.is_empty() {
            return Err(ParseError::InvalidFgPrintColourCombination);
        }
        return Ok(ParsedArgs::PrintColours(PrintColoursArgs {
            fg_args,
            bg,
            underline_colour,
            style,
        }));
    }

    // fish's historical behaviour: `reset` resets alone only as the first
    // argument.
    if is_builtin && fg_args.first().is_some_and(|fg| fg == "reset") {
        return Ok(ParsedArgs::SetFace(SpecifiedTextFace {
            reset: true,
            ..SpecifiedTextFace::default()
        }));
    }

    let mut fg_colours = std::mem::take(&mut read.fg_colours);
    let mut reset = read.reset;
    fg_colours.reserve(fg_args.len());
    for fg in fg_args {
        if is_builtin && fg == "reset" {
            continue;
        }
        if let Some(fg) = read.parse_colour(fg)? {
            if fg == Color::Normal {
                reset = true;
            }
            fg_colours.push(fg);
        }
    }
    // fish-shell issue 1323: several foreground colours; the best is taken.
    let fg = best_colour(fg_colours);
    Ok(ParsedArgs::SetFace(SpecifiedTextFace {
        fg,
        bg,
        underline_colour,
        style,
        reset,
    }))
}

#[cfg(test)]
mod tests {
    use atomos_aosh_color::{Color, Color24};

    use crate::prelude::*;
    use crate::terminal::{ColourSupport, set_colour_support};
    use crate::tests::prelude::serial;
    use crate::text_face::{
        ParseError, ParsedArgs, PrintColoursArgs, ResettableStyle, SpecifiedTextFace, TextFace,
        TextStyling, UnderlineStyle, parse_text_face, parse_text_face_and_options,
    };

    /// Reads `arguments` as `set_color` does, behind the command's name.
    fn builtin(
        arguments: &[&'static str],
    ) -> Result<ParsedArgs<'static, 'static>, ParseError<'static>> {
        let argv: Vec<&'static wstr> = std::iter::once("set_color")
            .chain(arguments.iter().copied())
            .map(|argument| &*Box::leak(WString::from_str(argument).into_boxed_utfstr()))
            .collect();
        parse_text_face_and_options(Vec::leak(argv), true)
    }

    /// The face `set_color` reads from `arguments`, if it reads one.
    fn face_of(arguments: &[&'static str]) -> Option<SpecifiedTextFace> {
        match builtin(arguments) {
            Ok(ParsedArgs::SetFace(face)) => Some(face),
            _ => None,
        }
    }

    /// The face `set_color` reads from `arguments`; fails if it reads none.
    fn builtin_face(arguments: &[&'static str]) -> SpecifiedTextFace {
        face_of(arguments).expect("set_color reads a face")
    }

    /// The face a colour variable holding `arguments` names.
    fn variable_face(arguments: &[&str]) -> SpecifiedTextFace {
        let arguments: Vec<WString> = arguments.iter().map(|&argument| argument.into()).collect();
        parse_text_face(&arguments)
    }

    /// A face of these styles and no colour.
    fn styled(style: TextStyling) -> SpecifiedTextFace {
        SpecifiedTextFace {
            style,
            ..SpecifiedTextFace::default()
        }
    }

    /// Named colour `index` of the 16, as `set_color.rst` lists them.
    fn named(index: u8) -> Color {
        Color::Named { idx: index }
    }

    mod reading {
        use atomos_aosh_color::{Color, Color24};

        use super::{builtin_face, named, styled, variable_face};
        use crate::text_face::{ResettableStyle, SpecifiedTextFace, TextStyling, UnderlineStyle};

        /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
        #[test]
        fn each_option_names_its_part_of_the_face() {
            let _serial = crate::tests::prelude::serial();
            let none = TextStyling::unknown();
            assert_eq!(
                builtin_face(&["--foreground", "red"]),
                SpecifiedTextFace {
                    fg: Some(named(1)),
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                builtin_face(&["-b", "blue"]),
                SpecifiedTextFace {
                    bg: Some(named(4)),
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                builtin_face(&["--underline-color", "green"]),
                SpecifiedTextFace {
                    underline_colour: Some(named(2)),
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                builtin_face(&["-o"]),
                styled(TextStyling { bold: true, ..none })
            );
            assert_eq!(
                builtin_face(&["--dim"]),
                styled(TextStyling { dim: true, ..none })
            );
            assert_eq!(
                builtin_face(&["--reset", "brcyan"]),
                SpecifiedTextFace {
                    fg: Some(named(14)),
                    reset: true,
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                builtin_face(&["--theme=default", "F27"]),
                SpecifiedTextFace {
                    fg: Some(Color::Rgb(Color24 {
                        r: 0xff,
                        g: 0x22,
                        b: 0x77
                    })),
                    ..SpecifiedTextFace::default()
                }
            );
        }

        /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
        #[test]
        fn a_resettable_style_is_on_without_a_value_or_with_on_and_off_with_off() {
            let _serial = crate::tests::prelude::serial();
            let none = TextStyling::unknown();
            for (arguments, style) in [
                (
                    ["-i"].as_slice(),
                    TextStyling {
                        italics: ResettableStyle::On(()),
                        ..none
                    },
                ),
                (
                    &["--italics=off"],
                    TextStyling {
                        italics: ResettableStyle::Off,
                        ..none
                    },
                ),
                (
                    &["-ion"],
                    TextStyling {
                        italics: ResettableStyle::On(()),
                        ..none
                    },
                ),
                (
                    &["-r"],
                    TextStyling {
                        reverse: ResettableStyle::On(()),
                        ..none
                    },
                ),
                (
                    &["--reverse=off"],
                    TextStyling {
                        reverse: ResettableStyle::Off,
                        ..none
                    },
                ),
                (
                    &["-s"],
                    TextStyling {
                        strikethrough: ResettableStyle::On(()),
                        ..none
                    },
                ),
                (
                    &["-soff"],
                    TextStyling {
                        strikethrough: ResettableStyle::Off,
                        ..none
                    },
                ),
            ] {
                assert_eq!(builtin_face(arguments), styled(style), "{arguments:?}");
            }
        }

        /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
        #[test]
        fn each_underline_style_is_read_and_a_bare_underline_is_single() {
            let _serial = crate::tests::prelude::serial();
            let none = TextStyling::unknown();
            for (argument, underline) in [
                ("-u", ResettableStyle::On(UnderlineStyle::Single)),
                (
                    "--underline=single",
                    ResettableStyle::On(UnderlineStyle::Single),
                ),
                (
                    "--underline=double",
                    ResettableStyle::On(UnderlineStyle::Double),
                ),
                ("-ucurly", ResettableStyle::On(UnderlineStyle::Curly)),
                (
                    "--underline=dotted",
                    ResettableStyle::On(UnderlineStyle::Dotted),
                ),
                (
                    "--underline=dashed",
                    ResettableStyle::On(UnderlineStyle::Dashed),
                ),
                ("--underline=off", ResettableStyle::Off),
            ] {
                assert_eq!(
                    builtin_face(&[argument]),
                    styled(TextStyling {
                        underline_style: underline,
                        ..none
                    }),
                    "{argument}"
                );
            }
        }

        /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
        #[test]
        fn normal_resets_and_a_leading_reset_resets_alone_for_the_builtin() {
            let _serial = crate::tests::prelude::serial();
            assert_eq!(
                builtin_face(&["normal"]),
                SpecifiedTextFace {
                    fg: Some(Color::Normal),
                    reset: true,
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                builtin_face(&["reset", "red"]),
                SpecifiedTextFace {
                    reset: true,
                    ..SpecifiedTextFace::default()
                }
            );
            // Not first: skipped, the colour after it read.
            assert_eq!(
                builtin_face(&["red", "reset"]),
                SpecifiedTextFace {
                    fg: Some(named(1)),
                    ..SpecifiedTextFace::default()
                }
            );
            // A variable knows no `reset` word: it is no colour, so skipped.
            assert_eq!(variable_face(&["reset", "red"]).fg, Some(named(1)));
            assert!(!variable_face(&["reset", "red"]).reset);
        }

        /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
        #[test]
        fn a_variable_reads_the_options_and_skips_a_colour_it_does_not_know() {
            let _serial = crate::tests::prelude::serial();
            assert_eq!(
                variable_face(&["0000ee", "--theme=default"]),
                SpecifiedTextFace {
                    fg: Some(Color::Rgb(Color24 {
                        r: 0,
                        g: 0,
                        b: 0xee
                    })),
                    ..SpecifiedTextFace::default()
                }
            );
            assert_eq!(
                variable_face(&["nosuchcolour", "--background=white", "-o"]),
                SpecifiedTextFace {
                    bg: Some(named(7)),
                    style: TextStyling {
                        bold: true,
                        ..TextStyling::unknown()
                    },
                    ..SpecifiedTextFace::default()
                }
            );
        }
    }

    mod refusing {
        use super::{builtin, variable_face};
        use crate::prelude::*;
        use crate::text_face::{ParseError, ParsedArgs, SpecifiedTextFace};

        /// Verifies: REQ-SHELL-102. Technique: partition. Oracle: specification.
        #[test]
        fn the_builtin_refuses_each_unreadable_face_naming_what_it_could_not_read() {
            let _serial = crate::tests::prelude::serial();
            assert_eq!(
                builtin(&["nosuchcolour"]),
                Err(ParseError::UnknownColour(L!("nosuchcolour")))
            );
            assert_eq!(
                builtin(&["-b", "beige"]),
                Err(ParseError::UnknownColour(L!("beige")))
            );
            assert_eq!(builtin(&["-f"]), Err(ParseError::MissingOptArg));
            assert_eq!(
                builtin(&["red", "--bold=yes"]),
                Err(ParseError::UnexpectedOptArg(2))
            );
            assert_eq!(builtin(&["-x"]), Err(ParseError::UnknownOption(1)));
            assert_eq!(
                builtin(&["--italics=maybe"]),
                Err(ParseError::InvalidOptArg(L!("--italics"), L!("maybe")))
            );
            assert_eq!(
                builtin(&["-rsometimes"]),
                Err(ParseError::InvalidOptArg(L!("--reverse"), L!("sometimes")))
            );
            assert_eq!(
                builtin(&["--strikethrough=no"]),
                Err(ParseError::InvalidOptArg(L!("--strikethrough"), L!("no")))
            );
            assert_eq!(
                builtin(&["--underline=wavy"]),
                Err(ParseError::UnknownUnderlineStyle(L!("wavy")))
            );
            assert_eq!(
                builtin(&["-f", "red", "blue"]),
                Err(ParseError::InvalidFgArgCombination)
            );
            assert_eq!(
                builtin(&["-c", "-f", "red"]),
                Err(ParseError::InvalidFgPrintColourCombination)
            );
        }

        /// Verifies: REQ-SHELL-102. Technique: partition. Oracle: specification.
        #[test]
        fn a_variable_whose_face_cannot_be_read_changes_nothing() {
            let _serial = crate::tests::prelude::serial();
            for arguments in [
                ["--underline=wavy"].as_slice(),
                &["-f", "red", "blue"],
                // The builtin's own options are unknown to a variable.
                &["--help"],
                &["-c"],
            ] {
                assert_eq!(
                    variable_face(arguments),
                    SpecifiedTextFace::default(),
                    "{arguments:?}"
                );
            }
            assert!(matches!(
                builtin(&["--help", "--nosuchoption"]),
                Ok(ParsedArgs::PrintHelp)
            ));
        }
    }

    /// Verifies: REQ-SHELL-101. Technique: partition. Oracle: specification.
    #[test]
    fn listing_colours_hands_the_colours_given_and_the_face_to_print_them_in() {
        let _serial = serial();
        let listed = |arguments: &[&'static str]| match builtin(arguments) {
            Ok(ParsedArgs::PrintColours(arguments)) => Some(arguments),
            _ => None,
        };
        assert_eq!(face_of(&["-c"]), None, "a list of colours is no face");
        assert_eq!(listed(&["red"]), None, "a face is no list of colours");
        let PrintColoursArgs {
            fg_args,
            bg,
            underline_colour,
            style,
        } = listed(&["-c", "-b", "black", "-o", "red", "green"])
            .expect("set_color -c lists colours");
        assert_eq!(fg_args, [L!("red"), L!("green")]);
        assert_eq!(bg, Some(Color::BLACK));
        assert_eq!(underline_colour, None);
        assert!(style.bold);
    }

    /// Verifies: REQ-SHELL-103. Technique: decision-table. Oracle: specification.
    #[test]
    fn of_several_colours_the_first_rgb_is_taken_unless_only_named_are_supported() {
        let _serial = serial();
        let rgb = Some(Color::Rgb(Color24 {
            r: 0x11,
            g: 0x22,
            b: 0x33,
        }));
        set_colour_support(ColourSupport {
            term_256color: true,
            term_24bit: true,
        });
        assert_eq!(builtin_face(&["red", "112233", "green"]).fg, rgb);
        assert_eq!(builtin_face(&["-b", "blue", "-b", "112233"]).bg, rgb);
        set_colour_support(ColourSupport {
            term_256color: false,
            term_24bit: false,
        });
        assert_eq!(builtin_face(&["112233", "red", "green"]).fg, Some(named(1)));
        assert_eq!(builtin_face(&["112233"]).fg, rgb);
        set_colour_support(ColourSupport::default());
    }

    /// Verifies: REQ-SHELL-105. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_face_laid_over_another_keeps_what_it_leaves_unchanged() {
        type Style = ResettableStyle<()>;
        let (unchanged, off, on) = (Style::Unchanged, Style::Off, Style::On(()));
        // Every rule of the two tables: (self, other) -> union, difference.
        for (this, other, union, difference) in [
            (unchanged, unchanged, unchanged, unchanged),
            (unchanged, off, off, unchanged),
            (unchanged, on, on, unchanged),
            (off, unchanged, off, off),
            (off, on, on, unchanged),
            (on, unchanged, on, on),
            (on, off, off, unchanged),
        ] {
            assert_eq!(this.union_prefer_right(other), union, "{this:?} {other:?}");
            assert_eq!(
                this.difference_prefer_empty(other),
                difference,
                "{this:?} {other:?}"
            );
        }

        let bold = TextStyling {
            bold: true,
            italics: on,
            ..TextStyling::unknown()
        };
        let dim = TextStyling {
            dim: true,
            italics: off,
            strikethrough: on,
            ..TextStyling::unknown()
        };
        assert_eq!(
            bold.union_prefer_right(dim),
            TextStyling {
                bold: true,
                dim: true,
                italics: off,
                strikethrough: on,
                ..TextStyling::unknown()
            }
        );
        assert_eq!(
            bold.difference_prefer_empty(dim),
            TextStyling {
                bold: true,
                ..TextStyling::unknown()
            }
        );
        assert!(TextStyling::unknown().is_empty());
        assert!(!bold.is_empty());
    }

    /// Verifies: REQ-SHELL-105. Technique: partition. Oracle: specification.
    #[test]
    fn the_terminal_s_default_face_says_every_part_and_the_unknown_face_none() {
        let mut default = TextFace::terminal_default();
        assert!(default.all_set());
        assert!(!TextFace::unknown().all_set());
        assert!(!TextFace::new(Color::Normal, Color::Normal, Color::None, default.style).all_set());
        default
            .style
            .inject_underline(ResettableStyle::On(UnderlineStyle::Curly));
        assert_eq!(
            default.style.underline_style(),
            ResettableStyle::On(UnderlineStyle::Curly)
        );
    }
}

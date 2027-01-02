// SPDX-License-Identifier: Apache-2.0

//! Path data as written: the grammar of SVG 2's `d` attribute (SVG 2,
//! section 9.3.9, "The grammar for path data"), read once into its
//! commands, each as its text wrote it -- its letter, whether its numbers
//! are absolute or relative, its numbers, and the byte it begins at.
//!
//! The commands are SVG's syntax, not a second path type: they say what
//! the text says, a relative number relative and a smooth curve without
//! its reflected control point. The one geometry they mean is
//! atomos-geometry's [`BezPath`](atomos_geometry::BezPath), which
//! [`PathData::converted`] makes of them.
//!
//! The grammar read is SVG 2's: a path begins with a moveto; a command's
//! letter is followed by whitespace and its numbers, each two separated by
//! a comma or whitespace or by nothing where the next number's sign or
//! point ends the one before (`M1.5.5` is two numbers, `M100-200` too);
//! numbers after a command's last one repeat it, a moveto's as linetos;
//! an arc's flags are single characters, `0` or `1`, and need no
//! separator (`a1 1 0 00 1 1`). A number is SVG 1.1's (SVG 1.1 Second
//! Edition, section 8.3.9, `fractional-constant`), which OpenRaster's
//! drawings are written by: a sign, digits, a point, digits, an exponent,
//! at least one digit before or after the point -- `1.` is one, `.` none. Whitespace is SVG 2's five characters: space, tab, line
//! feed, form feed and carriage return. A number a double cannot hold
//! (`1e999`) is refused where it begins, never read as infinity.
//!
//! An error is SVG 2's to handle (section 9.5.4, "Error handling in path
//! data"): a renderer draws the path up to the command that holds the
//! first error. So a refusal says the byte and what was expected there,
//! and hands over the commands read before that command
//! ([`Error::Malformed`]'s `before`), which the caller draws or refuses.
//!
//! The reading is held to the caller's budget: a work unit is spent on
//! each command as it begins, which stops it once its request is stale
//! (the budget's generation), and the bytes of the list of commands are
//! reserved before it grows and held for as long as the data lives. It
//! recurses nowhere, and looks at each byte of the text a bounded number
//! of times.

use std::fmt;
use std::mem::size_of;

use atomos_budget::{Budget, Exhausted, Reservation, Stop};

/// A coordinate pair as written: a point's two numbers, or an offset
/// from the current point's where its command is relative, or an arc's
/// two radii.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pair {
    /// Its first number: across.
    pub x: f64,
    /// Its second number: down.
    pub y: f64,
}

/// How a command's numbers place its points: its letter's case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coordinates {
    /// An upper-case letter: each number is a coordinate of the user
    /// space.
    Absolute,
    /// A lower-case letter: each number is an offset from the current
    /// point, where the command begins.
    Relative,
}

/// A command's letter, its case aside, and the numbers written after it:
/// SVG 2's ten commands (section 9.3.2 to 9.3.8).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Parameters {
    /// A moveto, `M`: a new subpath begins at `to`.
    Move {
        /// Where the subpath begins.
        to: Pair,
    },
    /// A closepath, `Z`: a straight line back to the subpath's start.
    Close,
    /// A lineto, `L`: a straight line to `to`.
    Line {
        /// Where the line ends.
        to: Pair,
    },
    /// A horizontal lineto, `H`: a straight line across to `x`.
    Horizontal {
        /// Where the line ends across.
        x: f64,
    },
    /// A vertical lineto, `V`: a straight line down to `y`.
    Vertical {
        /// Where the line ends down.
        y: f64,
    },
    /// A curveto, `C`: a cubic Bezier curve.
    Cubic {
        /// Its first control point.
        first: Pair,
        /// Its second control point.
        second: Pair,
        /// Where it ends.
        to: Pair,
    },
    /// A smooth curveto, `S`: a cubic Bezier curve whose first control
    /// point is the reflection of the one before's second, as written
    /// without it.
    SmoothCubic {
        /// Its second control point.
        second: Pair,
        /// Where it ends.
        to: Pair,
    },
    /// A quadratic Bezier curveto, `Q`.
    Quadratic {
        /// Its control point.
        control: Pair,
        /// Where it ends.
        to: Pair,
    },
    /// A smooth quadratic Bezier curveto, `T`: a quadratic Bezier curve
    /// whose control point is the reflection of the one before's, as
    /// written without it.
    SmoothQuadratic {
        /// Where it ends.
        to: Pair,
    },
    /// An elliptical arc, `A`, in SVG's endpoint parameterisation.
    Arc {
        /// Its radii, across and down before its rotation, as written:
        /// a negative one's sign is dropped when it is drawn.
        radii: Pair,
        /// The rotation of its x-axis against the user space's, in
        /// degrees.
        rotation: f64,
        /// Its large-arc flag: the arc of more than 180 degrees of the
        /// two.
        large_arc: bool,
        /// Its sweep flag: the arc drawn in the direction of growing
        /// angles.
        sweep: bool,
        /// Where it ends.
        to: Pair,
    },
}

impl Parameters {
    /// Its letter as an absolute command writes it, in upper case.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            Self::Move { .. } => 'M',
            Self::Close => 'Z',
            Self::Line { .. } => 'L',
            Self::Horizontal { .. } => 'H',
            Self::Vertical { .. } => 'V',
            Self::Cubic { .. } => 'C',
            Self::SmoothCubic { .. } => 'S',
            Self::Quadratic { .. } => 'Q',
            Self::SmoothQuadratic { .. } => 'T',
            Self::Arc { .. } => 'A',
        }
    }

    /// Its numbers in the order written, a flag as 0 or 1.
    pub fn numbers(self) -> impl Iterator<Item = f64> {
        let flag = |set: bool| f64::from(u8::from(set));
        let (values, count) = match self {
            Self::Close => ([0.0; 7], 0),
            Self::Horizontal { x: value } | Self::Vertical { y: value } => {
                ([value, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], 1)
            }
            Self::Move { to } | Self::Line { to } | Self::SmoothQuadratic { to } => {
                ([to.x, to.y, 0.0, 0.0, 0.0, 0.0, 0.0], 2)
            }
            Self::SmoothCubic { second: first, to } | Self::Quadratic { control: first, to } => {
                ([first.x, first.y, to.x, to.y, 0.0, 0.0, 0.0], 4)
            }
            Self::Cubic { first, second, to } => {
                ([first.x, first.y, second.x, second.y, to.x, to.y, 0.0], 6)
            }
            Self::Arc {
                radii,
                rotation,
                large_arc,
                sweep,
                to,
            } => (
                [
                    radii.x,
                    radii.y,
                    rotation,
                    flag(large_arc),
                    flag(sweep),
                    to.x,
                    to.y,
                ],
                7,
            ),
        };
        values.into_iter().take(count)
    }
}

/// A command of path data as written: SVG's syntax, not a second path
/// type -- what it means in the geometry is [`PathData::converted`]'s.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Command {
    /// The byte its letter stands at, or, where its letter is implied,
    /// the byte its first number begins at.
    pub offset: usize,
    /// Whether its letter is implied: numbers after a command's last
    /// one, which repeat it -- a moveto's as linetos (SVG 2, section
    /// 9.3.2).
    pub implied: bool,
    /// Its letter's case.
    pub coordinates: Coordinates,
    /// Its letter and its numbers.
    pub parameters: Parameters,
}

impl Command {
    /// Its letter in the case written; an implied one's the letter it
    /// repeats, `L` or `l` after a moveto.
    #[must_use]
    pub fn letter(self) -> char {
        let letter = self.parameters.letter();
        match self.coordinates {
            Coordinates::Absolute => letter,
            Coordinates::Relative => letter.to_ascii_lowercase(),
        }
    }
}

/// Path data read: its commands in the order written, the first a moveto,
/// their bytes held of the budget they were read under for as long as the
/// data lives.
#[derive(Debug)]
pub struct PathData {
    /// The commands; their capacity is what the reservation holds.
    commands: Vec<Command>,
    /// The bytes of the commands' capacity, of the reading's budget.
    reservation: Reservation,
}

impl PathData {
    /// The commands in the order written.
    #[must_use]
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// The refusal of the data at `malformed`, these commands read before
    /// it.
    fn refused(self, malformed: Malformed) -> Error {
        Error::Malformed {
            malformed,
            before: self,
        }
    }
}

/// What the grammar expected where path data broke it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    /// A moveto, `M` or `m`: what path data begins with.
    Moveto,
    /// A number.
    Number,
    /// A number a double holds: its literal is a number, too large for
    /// one.
    Finite,
    /// An arc's flag, `0` or `1`.
    Flag,
    /// A comma or whitespace: between an arc's rotation and its first
    /// flag.
    Separator,
    /// A command's letter: after a closepath, which takes no numbers.
    Command,
    /// A command's letter or a number repeating the command before.
    CommandOrNumber,
}

impl fmt::Display for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Moveto => "a moveto (M or m)",
            Self::Number => "a number",
            Self::Finite => "a number a double holds",
            Self::Flag => "a flag (0 or 1)",
            Self::Separator => "a comma or whitespace",
            Self::Command => "a command letter",
            Self::CommandOrNumber => "a command letter or a number",
        })
    }
}

atomos_error::error! {
    /// Where path data breaks the grammar, and what was expected there.
    #[error("path data: {expected} is expected at byte {offset}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed {
        /// The byte the grammar broke at: the beginning of a number that
        /// could not be read, or the byte that is not what was expected.
        pub offset: usize,
        /// What was expected there.
        pub expected: Expected,
    }
}

atomos_error::error! {
    /// Why path data was not read whole.
    #[derive(Debug)]
    pub enum Error {
        /// The data breaks the grammar. SVG 2 draws a path up to the command
        /// that holds the first error (section 9.5.4): `before` holds the
        /// commands read before that one, for a caller that draws them.
        #[error("{malformed}")]
        Malformed {
            /// Where and how the data breaks the grammar.
            malformed: Malformed,
            /// The commands read before the one that holds the error.
            before: PathData,
        },
        /// The budget refused a command's work or its bytes, or the request
        /// the reading was for is stale.
        #[error("path data is read only within its budget")]
        Stopped(#[from] Stop),
    }
}

/// The path data `text` says, read under `budget`: a work unit spent on
/// each command, the bytes of the list of commands reserved.
///
/// Empty data, or whitespace alone, is a path of no commands; any other
/// begins with a moveto.
///
/// # Errors
///
/// [`Error::Malformed`] where the text breaks the grammar, with the
/// commands before the one that holds the error; [`Error::Stopped`] where
/// the budget refuses or the request is stale.
pub fn read(text: &str, budget: &Budget) -> Result<PathData, Error> {
    budget.check()?;
    let mut reader = Reader { text, at: 0 };
    let mut read = PathData {
        commands: Vec::new(),
        reservation: budget.nothing(),
    };
    reader.spaces();
    let Some(first) = reader.peek() else {
        return Ok(read);
    };
    let mut next = match Letter::of(first) {
        Some((Letter::Move, coordinates)) => (Letter::Move, coordinates, false),
        _ => return Err(read.refused(reader.malformed(Expected::Moveto))),
    };
    loop {
        let (letter, coordinates, implied) = next;
        let offset = reader.at;
        budget.spend(1)?;
        if !implied {
            reader.at += 1;
            reader.spaces();
        }
        let parameters = match reader.parameters(letter) {
            Ok(parameters) => parameters,
            Err(malformed) => return Err(read.refused(malformed)),
        };
        pushed(
            &mut read.commands,
            Command {
                offset,
                implied,
                coordinates,
                parameters,
            },
            &mut read.reservation,
        )
        .map_err(Stop::from)?;
        next = match reader.following(letter, coordinates) {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(read),
            Err(malformed) => return Err(read.refused(malformed)),
        };
    }
}

/// `item` pushed onto `items`, the room it needs reserved first: a list
/// that is full grows by its own length, eight at the least, and the
/// bytes of that growth are drawn from `reservation` before it is made.
///
/// # Errors
///
/// [`Exhausted`] where the budget refuses the growth; `items` is then as
/// it was.
pub(crate) fn pushed<T>(
    items: &mut Vec<T>,
    item: T,
    reservation: &mut Reservation,
) -> Result<(), Exhausted> {
    if items.len() == items.capacity() {
        let more = items.capacity().max(8);
        let bytes = u64::try_from(more.saturating_mul(size_of::<T>())).unwrap_or(u64::MAX);
        reservation.grow(bytes)?;
        items.reserve_exact(more);
    }
    items.push(item);
    Ok(())
}

/// A command's letter, its case aside: which numbers it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Letter {
    /// `M`.
    Move,
    /// `Z`.
    Close,
    /// `L`.
    Line,
    /// `H`.
    Horizontal,
    /// `V`.
    Vertical,
    /// `C`.
    Cubic,
    /// `S`.
    SmoothCubic,
    /// `Q`.
    Quadratic,
    /// `T`.
    SmoothQuadratic,
    /// `A`.
    Arc,
}

impl Letter {
    /// The command `byte` is the letter of, and its coordinates; none
    /// where it is no command's letter.
    fn of(byte: u8) -> Option<(Self, Coordinates)> {
        let letter = match byte.to_ascii_uppercase() {
            b'M' => Self::Move,
            b'Z' => Self::Close,
            b'L' => Self::Line,
            b'H' => Self::Horizontal,
            b'V' => Self::Vertical,
            b'C' => Self::Cubic,
            b'S' => Self::SmoothCubic,
            b'Q' => Self::Quadratic,
            b'T' => Self::SmoothQuadratic,
            b'A' => Self::Arc,
            _ => return None,
        };
        let coordinates = if byte.is_ascii_uppercase() {
            Coordinates::Absolute
        } else {
            Coordinates::Relative
        };
        Some((letter, coordinates))
    }

    /// The command numbers after this one's last repeat: a moveto's are
    /// linetos (SVG 2, section 9.3.2); a closepath takes none.
    fn repeated(self) -> Option<Self> {
        match self {
            Self::Move => Some(Self::Line),
            Self::Close => None,
            other => Some(other),
        }
    }
}

/// Whether `byte` is whitespace as SVG 2's grammar says it (`wsp`): a
/// space, a tab, a line feed, a form feed or a carriage return.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0c | b'\r')
}

/// Whether a number may begin with `byte`: a sign, a digit or a point.
fn begins_number(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
}

/// A position in path data's text, read forwards.
struct Reader<'a> {
    /// The text.
    text: &'a str,
    /// The byte read next.
    at: usize,
}

impl Reader<'_> {
    /// The byte `ahead` bytes after the one read next, if the text holds
    /// it.
    fn ahead(&self, ahead: usize) -> Option<u8> {
        self.text
            .as_bytes()
            .get(self.at.saturating_add(ahead))
            .copied()
    }

    /// The byte read next, if the text holds one.
    fn peek(&self) -> Option<u8> {
        self.ahead(0)
    }

    /// `expected`, missed at the byte read next.
    fn malformed(&self, expected: Expected) -> Malformed {
        Malformed {
            offset: self.at,
            expected,
        }
    }

    /// Past whitespace (`wsp*`).
    fn spaces(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.at += 1;
        }
    }

    /// Past digits, and how many.
    fn digits(&mut self) -> usize {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
        self.at - start
    }

    /// Past a comma and whitespace around it, if there is any
    /// (`comma_wsp?`).
    fn separator(&mut self) {
        self.spaces();
        if self.peek() == Some(b',') {
            self.at += 1;
            self.spaces();
        }
    }

    /// Past a comma or whitespace that must be there (`comma_wsp`).
    fn required_separator(&mut self) -> Result<(), Malformed> {
        if self
            .peek()
            .is_some_and(|byte| is_space(byte) || byte == b',')
        {
            self.separator();
            Ok(())
        } else {
            Err(self.malformed(Expected::Separator))
        }
    }

    /// A number: a sign, digits, a point and digits, an exponent; at
    /// least one digit before or after the point, so that a point may end
    /// the digits before it (SVG 1.1's `1.`).
    fn number(&mut self) -> Result<f64, Malformed> {
        let start = self.at;
        if matches!(self.peek(), Some(b'+' | b'-')) {
            self.at += 1;
        }
        let mut digits = self.digits();
        if self.peek() == Some(b'.')
            && (digits > 0 || self.ahead(1).is_some_and(|byte| byte.is_ascii_digit()))
        {
            self.at += 1;
            digits += self.digits();
        }
        if digits == 0 {
            self.at = start;
            return Err(self.malformed(Expected::Number));
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let sign = usize::from(matches!(self.ahead(1), Some(b'+' | b'-')));
            if self
                .ahead(1 + sign)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                self.at += 1 + sign;
                self.digits();
            }
        }
        self.text
            .get(start..self.at)
            .and_then(|number| number.parse::<f64>().ok())
            .filter(|value| value.is_finite())
            .ok_or(Malformed {
                offset: start,
                expected: Expected::Finite,
            })
    }

    /// An arc's flag: `0` or `1`.
    fn flag(&mut self) -> Result<bool, Malformed> {
        let set = match self.peek() {
            Some(b'0') => false,
            Some(b'1') => true,
            _ => return Err(self.malformed(Expected::Flag)),
        };
        self.at += 1;
        Ok(set)
    }

    /// A coordinate pair: two numbers, a separator between them if any.
    fn pair(&mut self) -> Result<Pair, Malformed> {
        let x = self.number()?;
        self.separator();
        let y = self.number()?;
        Ok(Pair { x, y })
    }

    /// Two coordinate pairs, a separator between them if any.
    fn pairs(&mut self) -> Result<(Pair, Pair), Malformed> {
        let first = self.pair()?;
        self.separator();
        Ok((first, self.pair()?))
    }

    /// The numbers of a command of `letter`, from its first.
    fn parameters(&mut self, letter: Letter) -> Result<Parameters, Malformed> {
        Ok(match letter {
            Letter::Move => Parameters::Move { to: self.pair()? },
            Letter::Close => Parameters::Close,
            Letter::Line => Parameters::Line { to: self.pair()? },
            Letter::Horizontal => Parameters::Horizontal { x: self.number()? },
            Letter::Vertical => Parameters::Vertical { y: self.number()? },
            Letter::Cubic => {
                let (first, second) = self.pairs()?;
                self.separator();
                Parameters::Cubic {
                    first,
                    second,
                    to: self.pair()?,
                }
            }
            Letter::SmoothCubic => {
                let (second, to) = self.pairs()?;
                Parameters::SmoothCubic { second, to }
            }
            Letter::Quadratic => {
                let (control, to) = self.pairs()?;
                Parameters::Quadratic { control, to }
            }
            Letter::SmoothQuadratic => Parameters::SmoothQuadratic { to: self.pair()? },
            Letter::Arc => {
                let radii = self.pair()?;
                self.separator();
                let rotation = self.number()?;
                self.required_separator()?;
                let large_arc = self.flag()?;
                self.separator();
                let sweep = self.flag()?;
                self.separator();
                Parameters::Arc {
                    radii,
                    rotation,
                    large_arc,
                    sweep,
                    to: self.pair()?,
                }
            }
        })
    }

    /// What follows a command of `letter` in `coordinates`: the next
    /// command's letter, its coordinates and whether it is implied --
    /// numbers repeating this one, after a comma if one stands between --
    /// or none at the end of the text.
    fn following(
        &mut self,
        letter: Letter,
        coordinates: Coordinates,
    ) -> Result<Option<(Letter, Coordinates, bool)>, Malformed> {
        self.spaces();
        let Some(byte) = self.peek() else {
            return Ok(None);
        };
        if let Some((next, coordinates)) = Letter::of(byte) {
            return Ok(Some((next, coordinates, false)));
        }
        let Some(repeated) = letter.repeated() else {
            return Err(self.malformed(Expected::Command));
        };
        if byte == b',' {
            self.at += 1;
            self.spaces();
        } else if !begins_number(byte) {
            return Err(self.malformed(Expected::CommandOrNumber));
        }
        Ok(Some((repeated, coordinates, true)))
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use atomos_budget::{Budget, Cancellation, Exhausted, Limits, Resource, Stop};

    use super::{Command, Coordinates, Error, Expected, Malformed, Pair, Parameters, read};

    /// A budget that refuses nothing.
    fn unbounded() -> Budget {
        Budget::new(Limits::UNLIMITED)
    }

    /// `commands` as their letters and numbers, a command a part, an
    /// implied letter marked `*`: `M 1 2|L* 3 4`.
    fn written(commands: &[Command]) -> String {
        commands
            .iter()
            .map(|command| {
                let mut text = command.letter().to_string();
                if command.implied {
                    text.push('*');
                }
                for number in command.parameters.numbers() {
                    text.push(' ');
                    text.push_str(&number.to_string());
                }
                text
            })
            .collect::<Vec<_>>()
            .join("|")
    }

    /// The commands `text` reads as, written.
    fn commands_of(text: &str) -> String {
        written(read(text, &unbounded()).expect("read").commands())
    }

    /// Where `text` breaks the grammar, what was expected there, and the
    /// commands read before, written; none where it reads.
    fn breach_of(text: &str) -> Option<(usize, Expected, String)> {
        match read(text, &unbounded()) {
            Err(Error::Malformed { malformed, before }) => Some((
                malformed.offset,
                malformed.expected,
                written(before.commands()),
            )),
            Ok(_) | Err(Error::Stopped(_)) => None,
        }
    }

    /// Verifies: REQ-SVG-1, REQ-SVG-2. Technique: syntax. Oracle: specification (SVG 2 section 9.3.9's grammar, its prose in sections 9.3.2 to 9.3.8, SVG 1.1 section 8.3.9's number).
    #[test]
    fn every_production_of_the_grammar_reads_as_written() {
        for (text, commands) in [
            // An empty path, and whitespace alone: no commands.
            ("", ""),
            (" \t\n\u{c}\r", ""),
            // A moveto, absolute and relative, whitespace around.
            ("M1 2", "M 1 2"),
            ("m1 2", "m 1 2"),
            ("  M 1 , 2  ", "M 1 2"),
            ("M\u{c}1\r\n2\t", "M 1 2"),
            // Numbers: sign, digits, point, exponent; the next number's
            // sign or point ends the one before.
            ("M+1-.5", "M 1 -0.5"),
            ("M 100-200", "M 100 -200"),
            ("M0.6.5", "M 0.6 0.5"),
            ("M1.5.5", "M 1.5 0.5"),
            ("M1e2 1E-2", "M 100 0.01"),
            ("M1e+2,.5e1", "M 100 5"),
            ("M007 -0", "M 7 -0"),
            ("M1e2.5", "M 100 0.5"),
            // A point that ends the digits before it, SVG 1.1's.
            ("M1. 2.L3. 4.", "M 1 2|L 3 4"),
            ("M1..5", "M 1 0.5"),
            ("M1.e2-1.", "M 100 -1"),
            // Implied repetition: after a moveto, linetos in its case.
            ("M1 2 3 4 5 6", "M 1 2|L* 3 4|L* 5 6"),
            ("m1 2 3 4", "m 1 2|l* 3 4"),
            ("M1 2,3 4", "M 1 2|L* 3 4"),
            ("M1 2 , 3 4", "M 1 2|L* 3 4"),
            ("M1 2-3-4", "M 1 2|L* -3 -4"),
            // Commands without whitespace between, and with it.
            ("M1,2L3,4", "M 1 2|L 3 4"),
            ("M0 0 L 1 1 l 2 2", "M 0 0|L 1 1|l 2 2"),
            ("M0 0z", "M 0 0|z"),
            ("M0 0Zm1 1", "M 0 0|Z|m 1 1"),
            ("M0 0 Z L1 1 z z", "M 0 0|Z|L 1 1|z|z"),
            ("M0 0H1h2 3V4v5,6", "M 0 0|H 1|h 2|h* 3|V 4|v 5|v* 6"),
            (
                "M0 0C1 2 3 4 5 6 7 8 9 10 11 12",
                "M 0 0|C 1 2 3 4 5 6|C* 7 8 9 10 11 12",
            ),
            ("M0 0c1,2,3,4,5,6", "M 0 0|c 1 2 3 4 5 6"),
            ("M0 0S1 2 3 4s5 6 7 8", "M 0 0|S 1 2 3 4|s 5 6 7 8"),
            (
                "M0 0Q1 2 3 4q5 6 7 8 9 10 11 12",
                "M 0 0|Q 1 2 3 4|q 5 6 7 8|q* 9 10 11 12",
            ),
            ("M0 0T1 2t3 4 5 6", "M 0 0|T 1 2|t 3 4|t* 5 6"),
            // Arcs: flags single characters, separated or not.
            ("M0 0A1 2 30 1 0 4 5", "M 0 0|A 1 2 30 1 0 4 5"),
            ("M0 0a1 1 0 00 1 1", "M 0 0|a 1 1 0 0 0 1 1"),
            ("M0 0a1 1 0 0,1 1,1", "M 0 0|a 1 1 0 0 1 1 1"),
            ("M0 0a1,1,0,1,1,1,1", "M 0 0|a 1 1 0 1 1 1 1"),
            ("M0 0A1 1 0 0110 10", "M 0 0|A 1 1 0 0 1 10 10"),
            ("M0 0a-1 -2 -30 0 1 2 2", "M 0 0|a -1 -2 -30 0 1 2 2"),
            (
                "M0 0a1 1 0 1 1 2 2 3 3 0 0 0 4 4",
                "M 0 0|a 1 1 0 1 1 2 2|a* 3 3 0 0 0 4 4",
            ),
        ] {
            assert_eq!(commands_of(text), commands, "{text:?}");
            assert_eq!(breach_of(text), None, "{text:?}");
        }
    }

    /// Verifies: REQ-SVG-1. Technique: syntax. Oracle: specification (SVG 2 section 9.3.9's grammar, each production broken once; section 9.5.4: the commands before the one that holds the error).
    #[test]
    fn each_breach_of_the_grammar_is_refused_at_its_byte() {
        for (text, offset, expected, before) in [
            // Path data begins with a moveto.
            ("L1 1", 0, Expected::Moveto, ""),
            ("  x", 2, Expected::Moveto, ""),
            ("Z", 0, Expected::Moveto, ""),
            (",M1 1", 0, Expected::Moveto, ""),
            // A command's numbers, each there and each a number.
            ("M", 1, Expected::Number, ""),
            ("M1", 2, Expected::Number, ""),
            ("M,1 1", 1, Expected::Number, ""),
            ("M1,,1", 3, Expected::Number, ""),
            ("M. 1", 1, Expected::Number, ""),
            ("M- 1", 1, Expected::Number, ""),
            ("M+-1 1", 1, Expected::Number, ""),
            ("M1e 1", 2, Expected::Number, ""),
            ("M1e+ 1", 2, Expected::Number, ""),
            ("M0 0H", 5, Expected::Number, "M 0 0"),
            ("M0 0C1 2 3 4 5", 14, Expected::Number, "M 0 0"),
            ("M0 0q1 2 3", 10, Expected::Number, "M 0 0"),
            // A comma after a command's numbers asks for more of them.
            ("M1 1,", 5, Expected::Number, "M 1 1"),
            ("M1 1,L2 2", 5, Expected::Number, "M 1 1"),
            ("M1 1 L2", 7, Expected::Number, "M 1 1"),
            ("M1 1 2", 6, Expected::Number, "M 1 1"),
            ("M0 0 1 1 2", 10, Expected::Number, "M 0 0|L* 1 1"),
            // After a command, another or more numbers; after a
            // closepath, another command.
            ("M1 1 #", 5, Expected::CommandOrNumber, "M 1 1"),
            ("M1 1 x1 1", 5, Expected::CommandOrNumber, "M 1 1"),
            ("M1 1z 2", 6, Expected::Command, "M 1 1|z"),
            ("M1 1z,", 5, Expected::Command, "M 1 1|z"),
            // An arc: a separator after its rotation, then two flags.
            ("M0 0a1 1 0", 10, Expected::Separator, "M 0 0"),
            ("M0 0a1 1 0.5.5 1 1 1", 12, Expected::Separator, "M 0 0"),
            ("M0 0a1 1 0 2 1 1 1", 11, Expected::Flag, "M 0 0"),
            ("M0 0a1 1 0 0 x", 13, Expected::Flag, "M 0 0"),
            ("M0 0a1 1 0 0 1", 14, Expected::Number, "M 0 0"),
            (
                "M0 0a1 1 0 0 1 2 2 3 3 4",
                24,
                Expected::Separator,
                "M 0 0|a 1 1 0 0 1 2 2",
            ),
        ] {
            assert_eq!(
                breach_of(text),
                Some((offset, expected, before.to_owned())),
                "{text:?}"
            );
        }
    }

    /// Verifies: REQ-SVG-1, REQ-SVG-5. Technique: boundary. Oracle: specification (a number is finite: the largest double read, the next literal past it refused where it begins, one below the least read as nought).
    #[test]
    fn a_number_past_a_double_is_refused_where_it_begins() {
        assert_eq!(
            commands_of("M1.7976931348623157e308 -1.7976931348623157e308"),
            format!("M {} {}", f64::MAX, f64::MIN)
        );
        assert_eq!(commands_of("M1e-400 0"), "M 0 0");
        assert_eq!(commands_of(&format!("M0.{}1 0", "0".repeat(1000))), "M 0 0");
        assert_eq!(
            breach_of("M1.7976931348623159e308 0"),
            Some((1, Expected::Finite, String::new()))
        );
        assert_eq!(
            breach_of("M0 0L1 -1e999"),
            Some((7, Expected::Finite, "M 0 0".to_owned()))
        );
        assert_eq!(
            breach_of(&format!("M1{} 0", "0".repeat(400))),
            Some((1, Expected::Finite, String::new()))
        );
    }

    /// Verifies: REQ-SVG-2. Technique: partition. Oracle: specification (each command's letter, case, numbers and byte as the text writes them; an implied one at its first number).
    #[test]
    fn each_command_says_its_letter_case_numbers_and_byte() {
        let data = read("  M1 2 3 4L5 6 z a1 2 3 0 1 7 8", &unbounded()).expect("read");
        let to = |x, y| Pair { x, y };
        assert_eq!(
            data.commands(),
            [
                Command {
                    offset: 2,
                    implied: false,
                    coordinates: Coordinates::Absolute,
                    parameters: Parameters::Move { to: to(1.0, 2.0) },
                },
                Command {
                    offset: 7,
                    implied: true,
                    coordinates: Coordinates::Absolute,
                    parameters: Parameters::Line { to: to(3.0, 4.0) },
                },
                Command {
                    offset: 10,
                    implied: false,
                    coordinates: Coordinates::Absolute,
                    parameters: Parameters::Line { to: to(5.0, 6.0) },
                },
                Command {
                    offset: 15,
                    implied: false,
                    coordinates: Coordinates::Relative,
                    parameters: Parameters::Close,
                },
                Command {
                    offset: 17,
                    implied: false,
                    coordinates: Coordinates::Relative,
                    parameters: Parameters::Arc {
                        radii: to(1.0, 2.0),
                        rotation: 3.0,
                        large_arc: false,
                        sweep: true,
                        to: to(7.0, 8.0),
                    },
                },
            ]
        );
        let letters: String = data
            .commands()
            .iter()
            .map(|command| command.letter())
            .collect();
        assert_eq!(letters, "MLLza");
    }

    /// Verifies: REQ-SVG-1, REQ-SVG-2. Technique: partition. Oracle: specification (each of the ten commands' letter in either case and its numbers in the order SVG 2 writes them, a flag as 0 or 1).
    #[test]
    fn every_command_has_its_letter_and_numbers() {
        assert_eq!(
            commands_of(
                "M1 2L3 4H5V6C7 8 9 10 11 12S13 14 15 16Q17 18 19 20T21 22A23 24 25 1 0 26 27Z"
            ),
            "M 1 2|L 3 4|H 5|V 6|C 7 8 9 10 11 12|S 13 14 15 16|Q 17 18 19 20|T 21 22|\
             A 23 24 25 1 0 26 27|Z"
        );
        assert_eq!(
            commands_of(
                "m1 2l3 4h5v6c7 8 9 10 11 12s13 14 15 16q17 18 19 20t21 22a23 24 25 0 1 26 27z"
            ),
            "m 1 2|l 3 4|h 5|v 6|c 7 8 9 10 11 12|s 13 14 15 16|q 17 18 19 20|t 21 22|\
             a 23 24 25 0 1 26 27|z"
        );
    }

    /// Verifies: REQ-SVG-1. Technique: partition. Oracle: specification (each refusal said as a plain sentence: what was expected and the byte).
    #[test]
    fn every_refusal_is_said_as_a_sentence() {
        for (expected, sentence) in [
            (Expected::Moveto, "a moveto (M or m)"),
            (Expected::Number, "a number"),
            (Expected::Finite, "a number a double holds"),
            (Expected::Flag, "a flag (0 or 1)"),
            (Expected::Separator, "a comma or whitespace"),
            (Expected::Command, "a command letter"),
            (Expected::CommandOrNumber, "a command letter or a number"),
        ] {
            assert_eq!(
                Malformed {
                    offset: 12,
                    expected
                }
                .to_string(),
                format!("path data: {sentence} is expected at byte 12")
            );
        }
        let refusal = read("M0 0 L1", &unbounded()).expect_err("refused");
        assert_eq!(
            refusal.to_string(),
            "path data: a number is expected at byte 7"
        );
        let stopped =
            read("M0 0", &Budget::new(Limits { bytes: 0, work: 0 })).expect_err("stopped");
        assert_eq!(
            atomos_error::said(&stopped),
            "path data is read only within its budget: the budget refused 1 work units: 0 left"
        );
    }

    /// Verifies: REQ-SVG-3. Technique: boundary. Oracle: specification (a work unit a command: as many as the commands read, one fewer stops the reading at the last).
    #[test]
    fn a_work_unit_is_spent_on_each_command() {
        let text = "M0 0 1 1 2 2z";
        let budget = Budget::new(Limits {
            bytes: u64::MAX,
            work: 4,
        });
        assert_eq!(read(text, &budget).expect("read").commands().len(), 4);
        assert_eq!(budget.drawn(Resource::Work), 4);
        let short = Budget::new(Limits {
            bytes: u64::MAX,
            work: 3,
        });
        assert!(matches!(
            read(text, &short),
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Work,
                asked: 1,
                available: 0,
            })))
        ));
    }

    /// Verifies: REQ-SVG-3. Technique: boundary. Oracle: specification (the commands' bytes reserved before the list grows, held while the data or its refusal lives, given back when it goes; a growth past the bound refused).
    #[test]
    fn the_commands_bytes_are_reserved_before_they_are_held() {
        let eight = u64::try_from(8 * size_of::<Command>()).expect("small");
        let budget = Budget::new(Limits {
            bytes: eight,
            work: u64::MAX,
        });
        let data = read("M0 0 1 1 2 2 3 3 4 4 5 5 6 6 7 7", &budget).expect("read");
        assert_eq!(data.commands().len(), 8);
        assert_eq!(budget.drawn(Resource::Bytes), eight);
        drop(data);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        assert!(matches!(
            read("M0 0 1 1 2 2 3 3 4 4 5 5 6 6 7 7 8 8", &budget),
            Err(Error::Stopped(Stop::Exhausted(Exhausted {
                resource: Resource::Bytes,
                asked,
                available,
            }))) if asked == eight && available == 0
        ));
        assert_eq!(budget.drawn(Resource::Bytes), 0);
        let refusal = read("M0 0 1 1 #", &budget).expect_err("refused");
        assert_eq!(budget.drawn(Resource::Bytes), eight);
        drop(refusal);
        assert_eq!(budget.drawn(Resource::Bytes), 0);
    }

    /// Verifies: REQ-SVG-3. Technique: state-transition. Oracle: specification (a reading for a stale request stops before its first command, and at the command after its request went stale).
    #[test]
    fn a_stale_request_stops_the_reading() {
        let cancellation = Cancellation::new();
        let budget = Budget::new(Limits::UNLIMITED).with_ticket(cancellation.ticket());
        assert!(read("M0 0", &budget).is_ok());
        cancellation.advance();
        for text in ["", "M0 0"] {
            assert!(
                matches!(read(text, &budget), Err(Error::Stopped(Stop::Cancelled(_)))),
                "{text:?}"
            );
        }
    }
}

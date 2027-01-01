// SPDX-License-Identifier: GPL-3.0-or-later

//! A text Giac may be handed: mathematics of a small grammar, and nothing
//! else of Giac's language (preconditions GI-2, GI-5 and GI-6 of the
//! foreign module; decision 0204).
//!
//! Giac's language is a programming language: `read` reads and evaluates a
//! file and `read(n)` reads memory at any address, `rm` deletes a
//! directory's tree, `insmod` loads a shared object, `=` at the top
//! assigns a name every later evaluation sees, and `caseval` itself takes
//! texts such as `caseval contextptr`, `shell on` and `timeout 1` as
//! commands of its own (Giac 1.9.0.93, `src/gen.cc`, lines 16640 to
//! 16779) -- the last arming the watchdog that corrupts the process. A
//! binding that handed any text to `caseval` would let safe code do all of
//! that. So an [`Input`] is only a text of this grammar, checked byte by
//! byte:
//!
//! ```text
//! input   = { number | name | operator | "(" | ")" | "," | "=" }
//! number  = digits [ "." digits ]
//! name    = letter { letter | digit | "_" }        a symbol v0, v1, ...
//!                                                  or a word of WORDS
//! operator = "+" | "-" | "*" | "/" | "^" | "!"
//! ```
//!
//! with brackets that match, no deeper than [`DEEPEST_INPUT`], and `=`
//! only as an argument of [`EQUATION_WORDS`] -- the equation of `solve`,
//! the point of `series` -- never an assignment. Brackets alone do not
//! make an `=` safe: Giac's tree holds no node for them, and its parser
//! closes the brackets a text leaves open, so that `(v0=3)` and `(v0=3`
//! assign `v0` as `v0=3` does (measured on Debian's 1.9.0.93); an `=`
//! directly in the arguments of a call is an equation the command reads.
//! One in an argument at most: a second assigns nothing either, but no
//! command reads it (`solve(v0=1=v1,v0)` answers `[]`, and `series` an
//! equation between two series, measured), and the printer never writes
//! it. No space, quote, colon, semicolon, square bracket or other
//! character of Giac's language passes, and no name but the symbols and
//! [`WORDS`]: the commands the Calculator's algebra asks, the functions
//! and constants its answers use, and the one setting it changes, the unit
//! of angles. Every word that reaches the file system, memory, the process
//! or the watchdog is absent from it.

use std::ffi::{CStr, CString};

/// The longest text an [`Input`] holds, in bytes: a mebibyte. What the
/// Calculator asks of Giac is an expression a person typed and a command
/// around it, far below.
pub const LONGEST_INPUT: usize = 1 << 20;

/// The deepest brackets nest in an [`Input`]: above the 600 levels the
/// Calculator's own parser allows an expression, and measured to evaluate
/// in Giac's thread without exhausting its stack.
pub const DEEPEST_INPUT: usize = 1024;

/// The commands an `=` may stand directly in the arguments of: the
/// equation `solve` solves, and the point `series` expands at -- the only
/// `=` the Calculator's printer writes.
pub const EQUATION_WORDS: [&str; 2] = ["solve", "series"];

/// The names an [`Input`] may use besides its symbols: the commands of the
/// Calculator's allow-list, the functions and constants of Giac's language
/// its expressions and answers use, and `angle_radian`, the unit of angles.
pub const WORDS: [&str; 50] = [
    // The commands.
    "diff",
    "integrate",
    "limit",
    "series",
    "solve",
    "factor",
    "partfrac",
    "simplify",
    "normal",
    "sum",
    "laplace",
    "ilaplace",
    // The functions.
    "exp",
    "ln",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "sinh",
    "cosh",
    "tanh",
    "asinh",
    "acosh",
    "atanh",
    "sqrt",
    "surd",
    "abs",
    "sign",
    "floor",
    "ceil",
    "round",
    "frac",
    "re",
    "im",
    "conj",
    "comb",
    "perm",
    "Gamma",
    "erf",
    "Si",
    "Ci",
    "Ei",
    "order_size",
    // The constants.
    "pi",
    "i",
    "infinity",
    "undef",
    // The setting.
    "angle_radian",
];

atomos_error::error! {
    /// Why a text is no [`Input`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The text holds a zero byte, at which Giac would stop reading it.
        #[error("the text holds a zero byte at byte {position}, where Giac would stop reading it")]
        ZeroByte {
            /// Where the first zero byte is.
            position: usize,
        },
        /// The text is longer than [`LONGEST_INPUT`].
        #[error("the text is {length} bytes long, more than the {LONGEST_INPUT} Giac is handed")]
        TooLong {
            /// Its length in bytes.
            length: usize,
        },
        /// A character is none of the grammar's.
        #[error("the text holds {character:?} at byte {position}, which no input to Giac holds")]
        Character {
            /// Where it is.
            position: usize,
            /// The character.
            character: char,
        },
        /// A name is neither a symbol nor one of [`WORDS`].
        #[error("the text names {name:?}, which is no symbol and none of the words Giac is asked")]
        Name {
            /// The name.
            name: String,
        },
        /// An `=` stands elsewhere than directly in the arguments of one of
        /// [`EQUATION_WORDS`], where Giac may take it as an assignment, or is
        /// the second in one of their arguments, which no command reads.
        #[error(
            "the text has an = at byte {position} outside the arguments of solve or series, where Giac may assign, or a second in one, which no command reads"
        )]
        Assignment {
            /// Where the `=` is.
            position: usize,
        },
        /// A bracket is closed that was not opened, or opened and never
        /// closed, which Giac's parser would close by itself.
        #[error("the text's bracket at byte {position} is not matched")]
        Bracket {
            /// Where the unmatched bracket is.
            position: usize,
        },
        /// Brackets nest deeper than [`DEEPEST_INPUT`].
        #[error("the text nests brackets deeper than {DEEPEST_INPUT} at byte {position}")]
        Nesting {
            /// Where the bracket too deep is.
            position: usize,
        },
    }
}

/// A text Giac may be handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input(CString);

impl Input {
    /// The text as an input.
    ///
    /// # Errors
    ///
    /// The text is longer than [`LONGEST_INPUT`], holds a zero byte, or is
    /// not of the module's grammar.
    pub fn new(text: &str) -> Result<Self, Refusal> {
        if text.len() > LONGEST_INPUT {
            return Err(Refusal::TooLong { length: text.len() });
        }
        let input = CString::new(text).map_err(|error| Refusal::ZeroByte {
            position: error.nul_position(),
        })?;
        checked(text)?;
        Ok(Self(input))
    }

    /// One of the settings this crate itself sends, outside the grammar --
    /// `shell off`, the watchdog's time -- which no caller can write.
    pub(crate) fn setting(text: &'static CStr) -> Self {
        Self(CString::from(text))
    }

    /// The text, ended by its one zero byte.
    pub(crate) fn as_c_str(&self) -> &CStr {
        &self.0
    }

    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        // An `Input` is made of a `&str` alone, or of a setting this crate
        // writes in ASCII.
        self.0.to_str().unwrap_or_default()
    }
}

/// A bracket open while a text is checked.
struct Bracket {
    /// Where it is.
    position: usize,
    /// Whether it opened the arguments of one of the equation words.
    equation: bool,
    /// Whether the argument read in it has an `=` already.
    equal: bool,
}

/// A text held to the grammar: every character, name, `=` and bracket.
fn checked(text: &str) -> Result<(), Refusal> {
    let bytes = text.as_bytes();
    let mut open: Vec<Bracket> = Vec::new();
    // The name just read, where the last token was one.
    let mut called = None;
    let mut position = 0;
    while let Some(&byte) = bytes.get(position) {
        let start = position;
        position += 1;
        let name = called.take();
        match byte {
            b'0'..=b'9' => {
                position = digits_end(bytes, position);
                if bytes.get(position) == Some(&b'.')
                    && bytes.get(position + 1).is_some_and(u8::is_ascii_digit)
                {
                    position = digits_end(bytes, position + 1);
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' => {
                while bytes
                    .get(position)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                {
                    position += 1;
                }
                let name = &text[start..position];
                if !is_symbol(name) && !WORDS.contains(&name) {
                    return Err(Refusal::Name {
                        name: name.to_owned(),
                    });
                }
                called = Some(name);
            }
            b'(' => {
                if open.len() == DEEPEST_INPUT {
                    return Err(Refusal::Nesting { position: start });
                }
                open.push(Bracket {
                    position: start,
                    equation: name.is_some_and(|name| EQUATION_WORDS.contains(&name)),
                    equal: false,
                });
            }
            b')' => {
                if open.pop().is_none() {
                    return Err(Refusal::Bracket { position: start });
                }
            }
            b'=' => match open.last_mut() {
                Some(bracket) if bracket.equation && !bracket.equal => bracket.equal = true,
                _ => return Err(Refusal::Assignment { position: start }),
            },
            b',' => {
                if let Some(bracket) = open.last_mut() {
                    bracket.equal = false;
                }
            }
            b'+' | b'-' | b'*' | b'/' | b'^' | b'!' => {}
            _ => {
                return Err(Refusal::Character {
                    position: start,
                    character: text[start..].chars().next().unwrap_or_default(),
                });
            }
        }
    }
    open.first().map_or(Ok(()), |bracket| {
        Err(Refusal::Bracket {
            position: bracket.position,
        })
    })
}

/// Where a run of digits from `position` ends.
fn digits_end(bytes: &[u8], mut position: usize) -> usize {
    while bytes.get(position).is_some_and(u8::is_ascii_digit) {
        position += 1;
    }
    position
}

/// Whether a name is a symbol: `v` and a number without a leading nought.
fn is_symbol(name: &str) -> bool {
    name.strip_prefix('v').is_some_and(|digits| {
        !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
    })
}

#[cfg(test)]
mod tests {
    use super::{Input, LONGEST_INPUT, Refusal};

    #[test]
    fn a_text_of_mathematics_is_an_input_and_reads_back_whole() {
        let input = Input::new("diff(v0^3,v0)")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(input.text(), "diff(v0^3,v0)");
        assert_eq!(input.as_c_str().to_bytes(), b"diff(v0^3,v0)");
    }

    #[test]
    fn a_zero_byte_is_refused_where_it_stands() {
        assert_eq!(
            Input::new("1+\u{0}2"),
            Err(Refusal::ZeroByte { position: 2 })
        );
        assert_eq!(
            Refusal::ZeroByte { position: 2 }.to_string(),
            "the text holds a zero byte at byte 2, where Giac would stop reading it"
        );
    }

    #[test]
    fn a_text_longer_than_a_mebibyte_is_refused_and_one_as_long_is_not() {
        let longest = "1".repeat(LONGEST_INPUT);
        assert!(Input::new(&longest).is_ok());
        let longer = format!("{longest}1");
        assert_eq!(
            Input::new(&longer),
            Err(Refusal::TooLong {
                length: LONGEST_INPUT + 1
            })
        );
        assert_eq!(
            Refusal::TooLong { length: 7 }.to_string(),
            "the text is 7 bytes long, more than the 1048576 Giac is handed"
        );
    }

    #[test]
    fn every_command_of_caseval_s_own_and_every_word_beyond_the_list_is_refused() {
        let character = |position, character| {
            Err(Refusal::Character {
                position,
                character,
            })
        };
        let name = |name: &str| {
            Err(Refusal::Name {
                name: name.to_owned(),
            })
        };
        for (text, refusal) in [
            ("caseval contextptr", name("caseval")),
            ("shell on", name("shell")),
            ("timeout 1", name("timeout")),
            ("ckevery 1", name("ckevery")),
            ("read(0)", name("read")),
            ("rm(v0)", name("rm")),
            ("insmod(v0)", name("insmod")),
            ("purge(v0)", name("purge")),
            ("diff(v0,v0);system(v0)", character(11, ';')),
            ("v0:=1", character(2, ':')),
            ("1 +1", character(1, ' ')),
            ("\"rm\"", character(0, '"')),
            ("v0[0]", character(2, '[')),
            ("1.v0", character(1, '.')),
            (".5", character(0, '.')),
            ("\u{3c0}", character(0, '\u{3c0}')),
            ("e^v0", name("e")),
            ("v", name("v")),
            ("v01", name("v01")),
            ("v0x", name("v0x")),
            ("sin_(v0)", name("sin_")),
            ("v0=3", Err(Refusal::Assignment { position: 2 })),
            ("(v0)=3", Err(Refusal::Assignment { position: 4 })),
            // Brackets alone leave an `=` an assignment in Giac.
            ("(v0=3)", Err(Refusal::Assignment { position: 3 })),
            ("((v0=3))", Err(Refusal::Assignment { position: 4 })),
            ("sin(v0=3)", Err(Refusal::Assignment { position: 6 })),
            ("solve((v0=3),v0)", Err(Refusal::Assignment { position: 9 })),
            (
                "solve(sin(v0=1),v0)",
                Err(Refusal::Assignment { position: 12 }),
            ),
            // One `=` in an argument: an equation, not a chain of them.
            (
                "solve(v0=1=v1,v0)",
                Err(Refusal::Assignment { position: 10 }),
            ),
            (
                "series(v0,v0=0=1,3)",
                Err(Refusal::Assignment { position: 14 }),
            ),
            // An unmatched bracket, which Giac's parser would close.
            ("(v0", Err(Refusal::Bracket { position: 0 })),
            ("solve(v0=3,v0", Err(Refusal::Bracket { position: 5 })),
            ("diff(v0^2,v0))", Err(Refusal::Bracket { position: 13 })),
            ("))((", Err(Refusal::Bracket { position: 0 })),
        ] {
            assert_eq!(Input::new(text), refusal, "{text}");
        }
    }

    #[test]
    fn the_grammar_s_mathematics_is_an_input() {
        for text in [
            "solve(v0^2=4,v0)",
            "series(cos(v0),v0=0,4)",
            "limit(1/v0,v0,0,-1)",
            "integrate(exp(-v0^2),v0,-infinity,+infinity)",
            "simplify(3/2*v10!+0.125-v9^(1/2)*i*pi)",
            "angle_radian(0)",
            "sum(v0,v0,1,v1)",
            "1,2",
            "",
        ] {
            assert!(Input::new(text).is_ok(), "{text}");
        }
        for word in super::WORDS {
            let text = format!("{word}(v0)");
            assert!(Input::new(&text).is_ok(), "{text}");
        }
    }

    #[test]
    fn brackets_nest_up_to_their_deepest_and_no_deeper() {
        let deepest = format!(
            "{}v0{}",
            "(".repeat(super::DEEPEST_INPUT),
            ")".repeat(super::DEEPEST_INPUT)
        );
        assert!(Input::new(&deepest).is_ok());
        let deeper = format!("({deepest})");
        assert_eq!(
            Input::new(&deeper),
            Err(Refusal::Nesting {
                position: super::DEEPEST_INPUT
            })
        );
    }

    #[test]
    fn every_refusal_says_what_it_refused() {
        for (refusal, said) in [
            (
                Refusal::Character {
                    position: 3,
                    character: ';',
                },
                "the text holds ';' at byte 3, which no input to Giac holds",
            ),
            (
                Refusal::Name {
                    name: "rm".to_owned(),
                },
                "the text names \"rm\", which is no symbol and none of the words Giac is asked",
            ),
            (
                Refusal::Assignment { position: 2 },
                "the text has an = at byte 2 outside the arguments of solve or series, where Giac may assign, or a second in one, which no command reads",
            ),
            (
                Refusal::Bracket { position: 4 },
                "the text's bracket at byte 4 is not matched",
            ),
            (
                Refusal::Nesting { position: 9 },
                "the text nests brackets deeper than 1024 at byte 9",
            ),
        ] {
            assert_eq!(refusal.to_string(), said);
        }
    }

    #[test]
    fn a_setting_is_held_as_written() {
        assert_eq!(Input::setting(c"shell off").text(), "shell off");
    }
}

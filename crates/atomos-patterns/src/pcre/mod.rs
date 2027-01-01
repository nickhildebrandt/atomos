// SPDX-License-Identifier: Apache-2.0

//! PCRE, as Suricata's `pcre` keyword and a CRS rule's `@rx` write it: the
//! pattern read in PCRE2's 8-bit mode without UTF, the C locale's
//! character tables and the line feed as the newline, with the option
//! letters `i`, `s`, `m` and `x` (and `U`, PCRE2's ungreedy, and the
//! anchored and dollar-end-only options Suricata's `A` and `E` set) given
//! from outside, and inside also `n`, `xx` and the reset `^`. Suricata's
//! relative and buffer flags are the rule reader's, never this reader's.
//!
//! Where the references read a CRS `@rx` differently -- `ModSecurity` v3
//! with dot-all and multiline, Coraza 3.9 with dot-all alone -- the guard
//! engine takes the stricter reading by the operator's polarity (webguard
//! report, decision draft 0380): a positive `@rx`, an attack pattern, with
//! [`Flags::dot_all`] and [`Flags::multiline`], so that `^` also matches
//! after a line feed inside a value; a negated `!@rx`, a validation, with
//! [`Flags::dot_all`] alone, so that its anchors hold at the whole value's
//! ends and one conforming line cannot make a value pass. Which reading a
//! pattern gets is its caller's choice of [`Flags`]; this reader reads
//! each as the flags say.
//!
//! PCRE2's meanings, to the letter (`pcre2pattern`):
//!
//! - `$` outside multiline mode, and `\Z`, match at the subject's end and
//!   before a line feed that is its last byte. The program form has no
//!   assertion of that, so where nothing follows it in the pattern it is
//!   read as the end, or a final line feed and the end: a match exists
//!   exactly where PCRE2 finds one, and where it ends before a final line
//!   feed the match reported ends after it, and so does every group that
//!   holds the `$`. Where more of the pattern follows, it is refused by
//!   name ([`Refusal::EndBeforeMore`]).
//! - `^` in multiline mode matches after a line feed but not after one that
//!   ends the subject; read as the start of a line wherever what follows
//!   it must take at least one byte, refused where it need not
//!   ([`Refusal::LineStartAtEnd`]).
//! - `\s` is the tab, the line feed, the vertical tab, the form feed, the
//!   carriage return and the space; `\w`, `\d` and the case of `i` are
//!   ASCII's alone; a byte at or above 0x80 is itself, never part of a
//!   character.
//! - A counted repetition is written out in the program, so its count is
//!   bounded by the program's size ([`Limits`](crate::Limits)), and by
//!   PCRE2's own 65,535.
//!
//! What a linear automaton cannot run -- a back-reference, a lookaround, a
//! possessive quantifier or an atomic group, a subroutine or recursion, a
//! conditional, `\G`, `\K`, a backtracking verb -- is refused by name, so
//! that a caller counts and says what it does not carry, never reads it as
//! something else ([`Refusal::needs_backtracking`]).

use regex_syntax::hir::{Capture, Class, Hir, Look, Repetition};

use crate::pcre::syntax::{Assertion, Node, Reader};
use crate::program::Expression;

mod syntax;

/// The options a pattern is read with, as its delimiters' flags give them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one of PCRE2's options, set apart from every other"
)]
pub struct Flags {
    /// `i`: ASCII letters match either case.
    pub caseless: bool,
    /// `s`: `.` matches a line feed too.
    pub dot_all: bool,
    /// `m`: `^` and `$` match at the start and end of each line.
    pub multiline: bool,
    /// `x`: white space and `#` comments outside classes are ignored.
    pub extended: bool,
    /// PCRE2's ungreedy option: quantifiers are lazy unless followed by
    /// `?` (Suricata's `G`).
    pub ungreedy: bool,
    /// PCRE2's dollar-end-only option: `$` matches at the very end alone
    /// (Suricata's `E`).
    pub dollar_end_only: bool,
    /// PCRE2's anchored option: a match begins where the search begins
    /// (Suricata's `A`).
    pub anchored: bool,
}

/// What a pattern holds that is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// A back-reference: `\1`, `\g{..}`, `\k<..>`, `(?P=..)`.
    BackReference,
    /// A lookahead: `(?=` or `(?!`.
    Lookahead,
    /// A lookbehind: `(?<=` or `(?<!`.
    Lookbehind,
    /// A possessive quantifier: `*+`, `++`, `?+`, `{n,m}+`.
    PossessiveQuantifier,
    /// An atomic group: `(?>`.
    AtomicGroup,
    /// A subroutine call or a recursion: `(?R)`, `(?1)`, `(?&name)`.
    Subroutine,
    /// A conditional group: `(?(`.
    Conditional,
    /// A branch reset group: `(?|`.
    BranchReset,
    /// A callout: `(?C`.
    Callout,
    /// A backtracking control verb or a start-of-pattern option: `(*`.
    BacktrackingVerb,
    /// `\G`, the position where the last match ended.
    ContinuationAnchor,
    /// `\K`, which moves a match's start.
    MatchStartReset,
    /// `\R`, an atomic group of the newline sequences.
    NewlineSequence,
    /// `\X`, an extended grapheme cluster.
    GraphemeCluster,
    /// `\p` or `\P`, a Unicode property, which this mode has no use for.
    UnicodeProperty,
    /// `$` outside multiline mode, or `\Z`, with more of the pattern after
    /// it.
    EndBeforeMore,
    /// `^` in multiline mode where what follows need take no byte.
    LineStartAtEnd,
    /// A `)` with no group open.
    UnmatchedParenthesis,
    /// A group that does not close.
    UnclosedGroup,
    /// A class that does not close.
    UnclosedClass,
    /// A comment group that does not close.
    UnclosedComment,
    /// A quantifier with nothing before it to repeat.
    NothingToRepeat,
    /// A quantifier right after another: `a**`, `a{2}{3}`.
    QuantifierAfterQuantifier,
    /// A count above PCRE2's 65,535.
    RepetitionTooLarge,
    /// `{n,m}` with `m` below `n`.
    RepetitionOutOfOrder,
    /// A `\` at the pattern's end.
    TrailingBackslash,
    /// A backslash before a letter or digit that is no escape.
    UnknownEscape,
    /// An escape written wrongly: `\o`, `\x{..}` or `\c` without its
    /// form, or one a class may not hold.
    MalformedEscape,
    /// A code point above 255, which no byte is.
    CodePointTooLarge,
    /// A range out of order, or with a set at one end.
    InvalidRange,
    /// A POSIX class whose name PCRE2 does not know.
    UnknownPosixClass,
    /// A POSIX class outside brackets: `[:alpha:]` for `[[:alpha:]]`.
    PosixClassOutsideClass,
    /// A POSIX collating element, `[.a.]` or `[=a=]`, which PCRE2 does not
    /// support.
    PosixCollatingElement,
    /// A range inside a class with `\Q...\E` at one end.
    QuotationInClass,
    /// A group's name that is empty, begins with a digit or does not close.
    MalformedGroupName,
    /// A group's name a group before it has, which PCRE2 refuses without
    /// its DUPNAMES option.
    DuplicateGroupName,
    /// `(?P` followed by none of `<`, `=` and `>`.
    UnknownGroup,
    /// An option letter that is not read: one of `i`, `s`, `m`, `x`, `U`
    /// is.
    UnknownOption,
    /// Groups nested more than 250 deep.
    NestedTooDeeply,
}

impl Refusal {
    /// The refusal's word, as a count of refused patterns names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BackReference => "back-reference",
            Self::Lookahead => "lookahead",
            Self::Lookbehind => "lookbehind",
            Self::PossessiveQuantifier => "possessive-quantifier",
            Self::AtomicGroup => "atomic-group",
            Self::Subroutine => "subroutine",
            Self::Conditional => "conditional",
            Self::BranchReset => "branch-reset",
            Self::Callout => "callout",
            Self::BacktrackingVerb => "backtracking-verb",
            Self::ContinuationAnchor => "continuation-anchor",
            Self::MatchStartReset => "match-start-reset",
            Self::NewlineSequence => "newline-sequence",
            Self::GraphemeCluster => "grapheme-cluster",
            Self::UnicodeProperty => "unicode-property",
            Self::EndBeforeMore => "end-before-more",
            Self::LineStartAtEnd => "line-start-at-end",
            Self::UnmatchedParenthesis => "unmatched-parenthesis",
            Self::UnclosedGroup => "unclosed-group",
            Self::UnclosedClass => "unclosed-class",
            Self::UnclosedComment => "unclosed-comment",
            Self::NothingToRepeat => "nothing-to-repeat",
            Self::QuantifierAfterQuantifier => "quantifier-after-quantifier",
            Self::RepetitionTooLarge => "repetition-too-large",
            Self::RepetitionOutOfOrder => "repetition-out-of-order",
            Self::TrailingBackslash => "trailing-backslash",
            Self::UnknownEscape => "unknown-escape",
            Self::MalformedEscape => "malformed-escape",
            Self::CodePointTooLarge => "code-point-too-large",
            Self::InvalidRange => "invalid-range",
            Self::UnknownPosixClass => "unknown-posix-class",
            Self::PosixClassOutsideClass => "posix-class-outside-class",
            Self::PosixCollatingElement => "posix-collating-element",
            Self::QuotationInClass => "quotation-in-class",
            Self::MalformedGroupName => "malformed-group-name",
            Self::DuplicateGroupName => "duplicate-group-name",
            Self::UnknownGroup => "unknown-group",
            Self::UnknownOption => "unknown-option",
            Self::NestedTooDeeply => "nested-too-deeply",
        }
    }

    /// Whether the construct is PCRE2's and well formed, but needs a
    /// backtracking engine: what a bounded backtracking matcher carries,
    /// never what a mistake in the pattern is.
    #[must_use]
    pub fn needs_backtracking(self) -> bool {
        matches!(
            self,
            Self::BackReference
                | Self::Lookahead
                | Self::Lookbehind
                | Self::PossessiveQuantifier
                | Self::AtomicGroup
                | Self::Subroutine
                | Self::Conditional
                | Self::BranchReset
                | Self::Callout
                | Self::BacktrackingVerb
                | Self::ContinuationAnchor
                | Self::MatchStartReset
                | Self::NewlineSequence
                | Self::GraphemeCluster
                | Self::EndBeforeMore
                | Self::LineStartAtEnd
        )
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

atomos_error::error! {
    /// Why a pattern was refused, and where.
    #[error("{what} at byte {at}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// What was found.
        pub what: Refusal,
        /// The byte, counted from 0, where it begins.
        pub at: usize,
    }
}

/// Reads `pattern`, the part between a PCRE pattern's delimiters, with
/// `flags`.
///
/// # Errors
///
/// [`Error`], naming what was refused and where.
pub fn read(pattern: &[u8], flags: Flags) -> Result<Expression, Error> {
    let node = Reader::new(pattern, flags).read()?;
    let hir = lowered(&node, Rest::NOTHING)?;
    Ok(Expression::new(hir, flags.anchored))
}

/// What may follow a part of the pattern, as far as an assertion that
/// PCRE2 means otherwise than the program form needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rest {
    /// The fewest bytes it takes.
    least: usize,
    /// Whether it is nothing at all: no byte and no assertion.
    nothing: bool,
}

impl Rest {
    /// The rest of the pattern after its end.
    const NOTHING: Self = Self {
        least: 0,
        nothing: true,
    };

    /// This rest, after `hir`.
    fn after(self, hir: &Hir) -> Self {
        let properties = hir.properties();
        Self {
            least: self
                .least
                .saturating_add(properties.minimum_len().unwrap_or(0)),
            nothing: self.nothing
                && properties.maximum_len() == Some(0)
                && properties.look_set().is_empty(),
        }
    }
}

/// `node` in the program form, with `rest` after it.
fn lowered(node: &Node, rest: Rest) -> Result<Hir, Error> {
    Ok(match node {
        Node::Empty => Hir::empty(),
        Node::Class(class) => Hir::class(Class::Bytes(class.clone())),
        Node::Assert(assertion, at) => assertion_lowered(*assertion, rest, *at)?,
        Node::Group { index, name, node } => Hir::capture(Capture {
            index: *index,
            name: name.as_deref().map(Box::from),
            sub: Box::new(lowered(node, rest)?),
        }),
        Node::Concat(items) => {
            let mut lowered_items = Vec::with_capacity(items.len());
            let mut after = rest;
            for item in items.iter().rev() {
                let hir = lowered(item, after)?;
                after = after.after(&hir);
                lowered_items.push(hir);
            }
            lowered_items.reverse();
            Hir::concat(lowered_items)
        }
        Node::Alternation(branches) => Hir::alternation(
            branches
                .iter()
                .map(|branch| lowered(branch, rest))
                .collect::<Result<_, _>>()?,
        ),
        Node::Repeat {
            node,
            min,
            max,
            greedy,
        } => {
            let inner = if max.is_none_or(|max| max > 1) {
                Rest {
                    least: rest.least,
                    nothing: false,
                }
            } else {
                rest
            };
            Hir::repetition(Repetition {
                min: *min,
                max: *max,
                greedy: *greedy,
                sub: Box::new(lowered(node, inner)?),
            })
        }
    })
}

/// `assertion`, which stands at `at`, in the program form, with `rest`
/// after it.
fn assertion_lowered(assertion: Assertion, rest: Rest, at: usize) -> Result<Hir, Error> {
    Ok(match assertion {
        Assertion::Start => Hir::look(Look::Start),
        Assertion::End => Hir::look(Look::End),
        Assertion::LineEnd => Hir::look(Look::EndLF),
        Assertion::WordBoundary => Hir::look(Look::WordAscii),
        Assertion::NotWordBoundary => Hir::look(Look::WordAsciiNegate),
        Assertion::LineStart => {
            if rest.least == 0 {
                return Err(Error {
                    what: Refusal::LineStartAtEnd,
                    at,
                });
            }
            Hir::look(Look::StartLF)
        }
        Assertion::EndOrFinalLineFeed => {
            if !rest.nothing {
                return Err(Error {
                    what: Refusal::EndBeforeMore,
                    at,
                });
            }
            Hir::alternation(vec![
                Hir::look(Look::End),
                Hir::concat(vec![Hir::literal(*b"\n"), Hir::look(Look::End)]),
            ])
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{Flags, Refusal, read};
    use crate::program::{Limits, Program, Searched};

    /// Where the leftmost-first match of `pattern`, read with `flags`, ends
    /// in `haystack`.
    fn found(pattern: &[u8], flags: Flags, haystack: &[u8]) -> Searched {
        let expression = read(pattern, flags).expect("a pattern the reader reads");
        let program = Program::new(&expression, &Limits::default()).expect("a program");
        let mut steps = u64::MAX;
        program.leftmost(&mut program.cache(), haystack, 0, &mut steps)
    }

    /// Whether `pattern` with no flags matches `haystack` anywhere.
    fn matches(pattern: &[u8], haystack: &[u8]) -> bool {
        matches!(
            found(pattern, Flags::default(), haystack),
            Searched::Matched(_)
        )
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_crs_pattern_is_read_by_its_operator_s_polarity() {
        let positive = Flags {
            dot_all: true,
            multiline: true,
            ..Flags::DEFAULT
        };
        let negated = Flags {
            dot_all: true,
            ..Flags::DEFAULT
        };
        let value = b"name=x\nunion select 1";
        // A positive `@rx`: an attack on the second line of a value is
        // found, as ModSecurity v3 finds it.
        let attack = br"^union\s+select";
        assert_eq!(found(attack, positive, value), Searched::Matched(19));
        assert_eq!(found(attack, negated, value), Searched::Unmatched);
        // A negated `!@rx`: one conforming line does not make the value
        // conform, as Coraza reads it, so the negation fires.
        let validation = br"^[a-z=]+$";
        assert_eq!(found(validation, negated, value), Searched::Unmatched);
        assert_eq!(found(validation, positive, value), Searched::Matched(6));
        assert_eq!(found(validation, negated, b"name=x"), Searched::Matched(6));
    }

    /// What `pattern` is refused for, and where.
    fn refusal(pattern: &[u8]) -> (Refusal, usize) {
        let error = read(pattern, Flags::default()).expect_err("a refused pattern");
        (error.what, error.at)
    }

    /// The flags with only `i`.
    const CASELESS: Flags = Flags {
        caseless: true,
        dot_all: false,
        multiline: false,
        extended: false,
        ungreedy: false,
        dollar_end_only: false,
        anchored: false,
    };

    /// The flags with only `m`.
    const MULTILINE: Flags = Flags {
        multiline: true,
        ..Flags::DEFAULT
    };

    impl Flags {
        /// No flag, as a constant.
        const DEFAULT: Self = Self {
            caseless: false,
            dot_all: false,
            multiline: false,
            extended: false,
            ungreedy: false,
            dollar_end_only: false,
            anchored: false,
        };
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_dollar_matches_at_the_end_and_before_a_final_line_feed() {
        assert_eq!(found(b"a$", Flags::default(), b"a"), Searched::Matched(1));
        assert_eq!(found(b"a$", Flags::default(), b"a\n"), Searched::Matched(2));
        assert_eq!(
            found(b"a$", Flags::default(), b"a\n\n"),
            Searched::Unmatched
        );
        assert_eq!(found(b"a$", Flags::default(), b"a\nb"), Searched::Unmatched);
        assert_eq!(
            found(br"a\Z", Flags::default(), b"a\n"),
            Searched::Matched(2)
        );
        assert_eq!(
            found(br"a\z", Flags::default(), b"a\n"),
            Searched::Unmatched
        );
        assert_eq!(
            found(b"(?:x|a$)", Flags::default(), b"a\n"),
            Searched::Matched(2)
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn dollar_end_only_takes_the_final_line_feed_away() {
        let flags = Flags {
            dollar_end_only: true,
            ..Flags::DEFAULT
        };
        assert_eq!(found(b"a$", flags, b"a\n"), Searched::Unmatched);
        assert_eq!(found(b"a$", flags, b"a"), Searched::Matched(1));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_dollar_with_more_of_the_pattern_after_it_is_refused() {
        assert_eq!(refusal(b"a$b"), (Refusal::EndBeforeMore, 1));
        assert_eq!(refusal(b"(a$)+"), (Refusal::EndBeforeMore, 2));
        assert_eq!(refusal(br"a\Z\b"), (Refusal::EndBeforeMore, 1));
        assert!(Refusal::EndBeforeMore.needs_backtracking());
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn multiline_lines_begin_after_a_line_feed_that_is_not_the_last() {
        assert_eq!(found(b"^b", MULTILINE, b"a\nb"), Searched::Matched(3));
        assert_eq!(found(b"^b", Flags::default(), b"a\nb"), Searched::Unmatched);
        assert_eq!(found(b"a$", MULTILINE, b"a\nb"), Searched::Matched(1));
        assert_eq!(refusal_with(b"^$", MULTILINE), (Refusal::LineStartAtEnd, 0));
        assert_eq!(
            refusal_with(b"x(?m)^", Flags::default()),
            (Refusal::LineStartAtEnd, 5)
        );
    }

    /// What `pattern` read with `flags` is refused for, and where.
    fn refusal_with(pattern: &[u8], flags: Flags) -> (Refusal, usize) {
        let error = read(pattern, flags).expect_err("a refused pattern");
        (error.what, error.at)
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn white_space_holds_the_vertical_tab() {
        for byte in [b' ', b'\t', b'\n', 0x0B, 0x0C, b'\r'] {
            assert!(matches(br"\s", &[byte]), "{byte}");
            assert!(!matches(br"\S", &[byte]), "{byte}");
        }
        for byte in [0x85, 0xA0, b'a'] {
            assert!(!matches(br"\s", &[byte]), "{byte}");
        }
        assert!(matches(b"[[:space:]]", &[0x0B]));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn horizontal_and_vertical_spaces_are_pcre2_s_below_256() {
        for byte in [b'\t', b' ', 0xA0] {
            assert!(matches(br"\h", &[byte]), "{byte}");
        }
        for byte in [b'\n', 0x0B, 0x0C, b'\r', 0x85] {
            assert!(matches(br"\v", &[byte]), "{byte}");
            assert!(!matches(br"\h", &[byte]), "{byte}");
        }
        assert!(matches(br"\H", b"a"));
        assert!(matches(br"\V", b"a"));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn case_is_folded_for_ascii_letters_alone() {
        assert_eq!(found(b"admin", CASELESS, b"ADMIN"), Searched::Matched(5));
        assert_eq!(
            found(b"(?i)admin", Flags::default(), b"AdMiN"),
            Searched::Matched(5)
        );
        assert_eq!(found(br"\xe9", CASELESS, b"\xc9"), Searched::Unmatched);
        assert_eq!(found(b"[a-c]", CASELESS, b"B"), Searched::Matched(1));
        assert_eq!(found(b"[^a]", CASELESS, b"A"), Searched::Unmatched);
        assert_eq!(
            found(b"a(?i:b)c", Flags::default(), b"aBc"),
            Searched::Matched(3)
        );
        assert_eq!(
            found(b"a(?i:b)c", Flags::default(), b"aBC"),
            Searched::Unmatched
        );
        assert_eq!(
            found(b"(?i)a(?-i)b", Flags::default(), b"Ab"),
            Searched::Matched(2)
        );
        assert_eq!(
            found(b"(?i)a(?-i)b", Flags::default(), b"AB"),
            Searched::Unmatched
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_option_set_in_a_group_ends_with_it_and_holds_across_its_branches() {
        assert_eq!(
            found(b"(a(?i)b|c)", Flags::default(), b"C"),
            Searched::Matched(1)
        );
        assert_eq!(
            found(b"(a(?i)b)c", Flags::default(), b"aBC"),
            Searched::Unmatched
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn bytes_above_ascii_are_themselves() {
        assert!(matches(br"\x80\xff", b"\x80\xff"));
        assert!(matches(br"[\x80-\x9f]", b"\x90"));
        assert!(!matches(br"[\x80-\x9f]", b"\xa0"));
        assert!(matches(b".", b"\xff"));
        assert!(matches(br"\x{ff}", b"\xff"));
        assert_eq!(refusal(br"\x{100}"), (Refusal::CodePointTooLarge, 0));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_dot_takes_a_line_feed_only_in_dot_all_mode() {
        assert!(!matches(b"a.b", b"a\nb"));
        let flags = Flags {
            dot_all: true,
            ..Flags::DEFAULT
        };
        assert_eq!(found(b"a.b", flags, b"a\nb"), Searched::Matched(3));
        assert!(matches(b"a.b", b"a\rb"));
        assert!(matches(br"a\Nb", b"a\rb"));
        assert!(matches(br"a\Cb", b"a\nb"));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn extended_mode_passes_over_white_space_and_comments() {
        let flags = Flags {
            extended: true,
            ..Flags::DEFAULT
        };
        assert_eq!(
            found(b"a b # a comment\n c", flags, b"abc"),
            Searched::Matched(3)
        );
        assert_eq!(found(b"a +", flags, b"aaa"), Searched::Matched(3));
        assert_eq!(found(b"[ ]", flags, b" "), Searched::Matched(1));
        assert_eq!(found(br"a\ b", flags, b"a b"), Searched::Matched(3));
        assert_eq!(
            found(b"(?x) a b", Flags::default(), b"ab"),
            Searched::Matched(2)
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_quantifier_is_greedy_lazy_or_turned_by_ungreedy() {
        assert_eq!(found(b"a+", Flags::default(), b"aaa"), Searched::Matched(3));
        assert_eq!(
            found(b"a+?", Flags::default(), b"aaa"),
            Searched::Matched(1)
        );
        let flags = Flags {
            ungreedy: true,
            ..Flags::DEFAULT
        };
        assert_eq!(found(b"a+", flags, b"aaa"), Searched::Matched(1));
        assert_eq!(found(b"a+?", flags, b"aaa"), Searched::Matched(3));
        assert_eq!(
            found(b"(?U)a*", Flags::default(), b"aaa"),
            Searched::Matched(0)
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn counted_repetitions_take_pcre2_s_forms() {
        assert_eq!(
            found(b"a{2}", Flags::default(), b"aaa"),
            Searched::Matched(2)
        );
        assert_eq!(
            found(b"a{2,}", Flags::default(), b"aaaa"),
            Searched::Matched(4)
        );
        assert_eq!(
            found(b"a{1,2}", Flags::default(), b"aaa"),
            Searched::Matched(2)
        );
        assert_eq!(
            found(b"xa{,2}", Flags::default(), b"xaaa"),
            Searched::Matched(3)
        );
        assert_eq!(
            found(b"a{ 1 , 2 }", Flags::default(), b"aaa"),
            Searched::Matched(2)
        );
        assert_eq!(
            found(b"a{x}", Flags::default(), b"a{x}"),
            Searched::Matched(4)
        );
        assert_eq!(
            found(b"a{,}", Flags::default(), b"a{,}"),
            Searched::Matched(4)
        );
        assert_eq!(found(b"{", Flags::default(), b"{"), Searched::Matched(1));
        assert_eq!(refusal(b"a{3,2}"), (Refusal::RepetitionOutOfOrder, 1));
        assert_eq!(refusal(b"a{65536}"), (Refusal::RepetitionTooLarge, 1));
        assert_eq!(refusal(b"{2}"), (Refusal::NothingToRepeat, 0));
        assert!(matches(br"[^\n]{1200}", &[b'x'; 1200]));
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn escapes_name_the_bytes_pcre2_gives_them() {
        assert!(matches(br"\a\e\f\n\r\t", b"\x07\x1b\x0c\n\r\t"));
        assert!(matches(br"\0\012\o{101}\x41\x4", b"\0\nAA\x04"));
        assert!(matches(br"\cA\c[", b"\x01\x1b"));
        assert!(matches(br"\.\*\/", b".*/"));
        assert!(matches(br"\Qa.b\E.", b"a.bx"));
        assert!(!matches(br"\Qa.b", b"axb"));
        assert!(matches(br"a\Eb", b"ab"));
        assert_eq!(refusal(br"\q"), (Refusal::UnknownEscape, 0));
        assert_eq!(refusal(b"ab\\"), (Refusal::TrailingBackslash, 2));
        assert_eq!(refusal(br"\c"), (Refusal::MalformedEscape, 0));
        assert_eq!(refusal(br"\o{8}"), (Refusal::MalformedEscape, 0));
        assert_eq!(refusal(br"\x{zz}"), (Refusal::MalformedEscape, 0));
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn a_number_after_a_backslash_is_a_back_reference_or_octal() {
        assert_eq!(refusal(br"(a)\1"), (Refusal::BackReference, 3));
        assert_eq!(refusal(br"\8"), (Refusal::BackReference, 0));
        assert!(matches(br"\101", b"A"));
        assert_eq!(
            refusal(br"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)\10"),
            (Refusal::BackReference, 30)
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn classes_hold_ranges_escapes_and_posix_names() {
        assert!(matches(b"[]a]", b"]"));
        assert!(matches(b"[^]a]", b"b"));
        assert!(matches(b"[a-]", b"-"));
        assert!(matches(br"[\d.]", b"."));
        assert!(matches(br"[\b]", b"\x08"));
        assert!(matches(br"[\x41-\x43]", b"B"));
        assert!(matches(br"[\101]", b"A"));
        assert!(matches(b"[[:alpha:][:digit:]]", b"7"));
        assert!(!matches(b"[[:^alpha:]]", b"q"));
        assert!(matches(b"[[:x]", b":"));
        assert!(matches(b"[[:punct:]]", b"~"));
        for name in [
            "alnum", "ascii", "blank", "cntrl", "graph", "lower", "print", "upper", "word",
            "xdigit",
        ] {
            let pattern = format!("[[:{name}:]]");
            assert!(read(pattern.as_bytes(), Flags::default()).is_ok(), "{name}");
        }
        assert_eq!(refusal(b"[[:nothing:]]"), (Refusal::UnknownPosixClass, 1));
        assert_eq!(refusal(b"[[:a-z:]]"), (Refusal::UnknownPosixClass, 1));
        assert_eq!(refusal(b"[:alpha:]"), (Refusal::PosixClassOutsideClass, 0));
        assert_eq!(refusal(b"[[.a.]]"), (Refusal::PosixCollatingElement, 1));
        assert_eq!(refusal(b"[[=a=]]"), (Refusal::PosixCollatingElement, 1));
        assert!(matches(b"[:a]", b"a"));
        assert_eq!(refusal(b"[z-a]"), (Refusal::InvalidRange, 1));
        assert_eq!(refusal(br"[\d-z]"), (Refusal::InvalidRange, 1));
        assert_eq!(refusal(br"[a-\d]"), (Refusal::InvalidRange, 1));
        assert_eq!(refusal(b"[a-[:digit:]]"), (Refusal::InvalidRange, 1));
        assert_eq!(refusal(b"[abc"), (Refusal::UnclosedClass, 0));
        assert!(matches(br"[\Qa]\E]", b"]"));
        assert!(matches(br"[\Qa-z\E]", b"-"));
        assert!(!matches(br"[\Qa-z\E]", b"q"));
        assert!(matches(br"[x\E]", b"x"));
        assert_eq!(refusal(br"[\Qa\E-z]"), (Refusal::QuotationInClass, 6));
        assert_eq!(refusal(br"[a-\Qz\E]"), (Refusal::QuotationInClass, 3));
        assert_eq!(refusal(br"[\N]"), (Refusal::MalformedEscape, 1));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn rare_escapes_and_edges_are_read_as_pcre2_reads_them() {
        let flags = Flags::default();
        assert_eq!(found(br"\Aab", flags, b"ab"), Searched::Matched(2));
        assert_eq!(found(br"\Aab", flags, b"xab"), Searched::Unmatched);
        assert!(matches(br"\Qa\E", b"a"));
        assert!(matches(br"\D", b"a"));
        assert!(!matches(br"\D", b"1"));
        assert!(matches(br"\W", b"-"));
        assert!(!matches(br"\W", b"_"));
        assert!(matches(br"[\8]", b"8"));
        assert!(matches(b"(?s)a.b", b"a\nb"));
        assert_eq!(refusal(br"\o1"), (Refusal::MalformedEscape, 0));
        assert_eq!(refusal(br"\x{100}"), (Refusal::CodePointTooLarge, 0));
        assert_eq!(refusal(br"\o{400}"), (Refusal::CodePointTooLarge, 0));
        assert_eq!(refusal(br"[\pL]"), (Refusal::UnicodeProperty, 1));
        assert_eq!(refusal(b"[\\"), (Refusal::TrailingBackslash, 1));
        assert_eq!(refusal(b"[.a.]"), (Refusal::PosixCollatingElement, 0));
        assert_eq!(refusal(br"[[:a\]b:]]"), (Refusal::UnknownPosixClass, 1));
        assert_eq!(refusal(b"[[:abc"), (Refusal::UnclosedClass, 0));
        assert_eq!(refusal(b"(?"), (Refusal::UnclosedGroup, 0));
        assert_eq!(refusal(b"(?:a|b$)c"), (Refusal::EndBeforeMore, 6));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn caseless_lower_and_upper_are_alpha_before_a_negation() {
        for pattern in [&b"(?i)[[:^lower:]]"[..], b"(?i)[[:^upper:]]"] {
            assert!(!matches(pattern, b"a"));
            assert!(!matches(pattern, b"Z"));
            assert!(matches(pattern, b"1"));
        }
        assert!(matches(b"(?i)[[:lower:]]", b"Q"));
        assert!(!matches(b"[[:^lower:]]", b"a"));
        assert!(matches(b"[[:^lower:]]", b"A"));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_quantifier_repeats_one_item_once() {
        assert_eq!(refusal(b"a**"), (Refusal::QuantifierAfterQuantifier, 2));
        assert_eq!(refusal(b"a{2}{3}"), (Refusal::QuantifierAfterQuantifier, 4));
        assert_eq!(refusal(b"a+?+"), (Refusal::QuantifierAfterQuantifier, 3));
        assert_eq!(refusal(br"a*\E+"), (Refusal::QuantifierAfterQuantifier, 4));
        assert_eq!(refusal(b"a(?i)+"), (Refusal::NothingToRepeat, 5));
        assert_eq!(refusal(br"\E+"), (Refusal::NothingToRepeat, 2));
        let many = [b"a".to_vec(), vec![b'*'; 20_000]].concat();
        assert_eq!(refusal(&many), (Refusal::QuantifierAfterQuantifier, 2));
        let flags = Flags::default();
        assert_eq!(found(br"a\E+", flags, b"aaa"), Searched::Matched(3));
        assert_eq!(found(br"a(?#note)+", flags, b"aaa"), Searched::Matched(3));
        assert_eq!(found(br"a\Q\E{2}", flags, b"aaa"), Searched::Matched(2));
        assert_eq!(found(br"\Qab\E+", flags, b"abb"), Searched::Matched(3));
        assert_eq!(found(br"\Qab\E{2}", flags, b"abab"), Searched::Unmatched);
        assert_eq!(found(br"x\Qab\E{2}", flags, b"xabb"), Searched::Matched(4));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn options_n_xx_and_the_reset_are_pcre2_s() {
        let expression = read(b"(?n)(a)(?<b>b)", Flags::default()).expect("read");
        let program = Program::new(&expression, &Limits::default()).expect("a program");
        let mut steps = u64::MAX;
        let captures = program
            .captures(b"ab", 0, &mut steps)
            .expect("granted")
            .expect("a match");
        assert_eq!(captures.len(), 2);
        assert_eq!(program.group("b"), Some(1));
        assert!(!matches(b"(?xx)[a b]", b" "));
        assert!(matches(b"(?xx)[a b]", b"b"));
        assert!(matches(b"(?x)[a b]", b" "));
        assert!(matches(b"(?xx)(?x)[a b]c", b"bc"));
        assert!(matches(b"(?xx)(?-x)[a b]", b" "));
        assert!(matches(b"(?i)a(?^)a", b"Aa"));
        assert!(!matches(b"(?i)a(?^)a", b"AA"));
        assert!(matches(b"(?i)a(?^i)a", b"AA"));
        assert_eq!(refusal(b"(?^-i)a"), (Refusal::UnknownOption, 3));
        assert!(matches(b"(?x)a\x85b", b"ab"));
        assert_eq!(refusal(br"\N{U+41}"), (Refusal::MalformedEscape, 0));
        assert!(matches(br"^\N{2}$", b"ab"));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn groups_capture_by_number_and_name() {
        let expression = read(
            br"(?<user>\w+)@(?P<host>[a-z.]+)(?'port':\d+)?(?:x)",
            Flags::default(),
        )
        .expect("read");
        let program = Program::new(&expression, &Limits::default()).expect("a program");
        assert_eq!(program.group("user"), Some(1));
        assert_eq!(program.group("host"), Some(2));
        assert_eq!(program.group("port"), Some(3));
        let mut steps = u64::MAX;
        let captures = program
            .captures(b"to ann@example.org:25x", 0, &mut steps)
            .expect("granted")
            .expect("a match");
        assert_eq!(captures.get(1), Some(3..6));
        assert_eq!(captures.get(2), Some(7..18));
        assert_eq!(captures.get(3), Some(18..21));
        assert_eq!(refusal(b"(?<1a>x)"), (Refusal::MalformedGroupName, 0));
        assert_eq!(
            refusal(b"(?<x>a)|(?<x>b)"),
            (Refusal::DuplicateGroupName, 8)
        );
        assert_eq!(
            refusal(b"(?<x>a)(?P<x>b)"),
            (Refusal::DuplicateGroupName, 7)
        );
        assert!(read(b"(?<x>a)(?<y>b)", Flags::default()).is_ok());
        assert_eq!(refusal(b"(?Px)"), (Refusal::UnknownGroup, 0));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn comments_and_option_settings_match_nothing() {
        assert!(matches(b"a(?#a comment)b", b"ab"));
        assert_eq!(refusal(b"a(?#open"), (Refusal::UnclosedComment, 1));
        assert_eq!(refusal(b"(?q)"), (Refusal::UnknownOption, 2));
        assert_eq!(refusal(b"(?i"), (Refusal::UnclosedGroup, 0));
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn what_needs_backtracking_is_refused_by_name() {
        let cases: [(&[u8], Refusal); 21] = [
            (br"(?=a)", Refusal::Lookahead),
            (br"(?!a)", Refusal::Lookahead),
            (br"(?<=a)", Refusal::Lookbehind),
            (br"(?<!a)", Refusal::Lookbehind),
            (br"a*+", Refusal::PossessiveQuantifier),
            (br"a{2}+", Refusal::PossessiveQuantifier),
            (br"(?>a)", Refusal::AtomicGroup),
            (br"(?R)", Refusal::Subroutine),
            (br"(a)(?1)", Refusal::Subroutine),
            (br"(?-1)", Refusal::Subroutine),
            (br"(?&name)", Refusal::Subroutine),
            (br"(?P>name)", Refusal::Subroutine),
            (br"(?(1)a|b)", Refusal::Conditional),
            (br"(?|a)", Refusal::BranchReset),
            (br"(?C1)", Refusal::Callout),
            (br"(*SKIP)", Refusal::BacktrackingVerb),
            (br"\G", Refusal::ContinuationAnchor),
            (br"a\K", Refusal::MatchStartReset),
            (br"\R", Refusal::NewlineSequence),
            (br"\X", Refusal::GraphemeCluster),
            (br"\k<a>", Refusal::BackReference),
        ];
        for (pattern, expected) in cases {
            let error = read(pattern, Flags::default()).expect_err("refused");
            assert_eq!(error.what, expected, "{}", String::from_utf8_lossy(pattern));
            assert!(expected.needs_backtracking());
        }
        assert_eq!(refusal(br"(?P=a)"), (Refusal::BackReference, 0));
        assert_eq!(refusal(br"\p{L}"), (Refusal::UnicodeProperty, 0));
        assert!(!Refusal::UnicodeProperty.needs_backtracking());
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn malformed_patterns_are_refused_where_they_go_wrong() {
        assert_eq!(refusal(b"a)"), (Refusal::UnmatchedParenthesis, 1));
        assert_eq!(refusal(b"(a"), (Refusal::UnclosedGroup, 0));
        assert_eq!(refusal(b"*a"), (Refusal::NothingToRepeat, 0));
        assert_eq!(refusal(b"^*"), (Refusal::NothingToRepeat, 0));
        let deep = format!("{}a{}", "(".repeat(251), ")".repeat(251));
        assert_eq!(refusal(deep.as_bytes()).0, Refusal::NestedTooDeeply);
        assert_eq!(
            read(b"", Flags::default()).map(|expression| expression.is_anchored()),
            Ok(false)
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: syntax. Oracle: specification.
    #[test]
    fn every_refusal_has_a_word_of_its_own() {
        let all = [
            Refusal::BackReference,
            Refusal::Lookahead,
            Refusal::Lookbehind,
            Refusal::PossessiveQuantifier,
            Refusal::AtomicGroup,
            Refusal::Subroutine,
            Refusal::Conditional,
            Refusal::BranchReset,
            Refusal::Callout,
            Refusal::BacktrackingVerb,
            Refusal::ContinuationAnchor,
            Refusal::MatchStartReset,
            Refusal::NewlineSequence,
            Refusal::GraphemeCluster,
            Refusal::UnicodeProperty,
            Refusal::EndBeforeMore,
            Refusal::LineStartAtEnd,
            Refusal::UnmatchedParenthesis,
            Refusal::UnclosedGroup,
            Refusal::UnclosedClass,
            Refusal::UnclosedComment,
            Refusal::NothingToRepeat,
            Refusal::QuantifierAfterQuantifier,
            Refusal::RepetitionTooLarge,
            Refusal::RepetitionOutOfOrder,
            Refusal::TrailingBackslash,
            Refusal::UnknownEscape,
            Refusal::MalformedEscape,
            Refusal::CodePointTooLarge,
            Refusal::InvalidRange,
            Refusal::UnknownPosixClass,
            Refusal::PosixClassOutsideClass,
            Refusal::PosixCollatingElement,
            Refusal::QuotationInClass,
            Refusal::MalformedGroupName,
            Refusal::DuplicateGroupName,
            Refusal::UnknownGroup,
            Refusal::UnknownOption,
            Refusal::NestedTooDeeply,
        ];
        let words: std::collections::BTreeSet<&str> =
            all.iter().map(|refusal| refusal.word()).collect();
        assert_eq!(words.len(), all.len());
        assert_eq!(Refusal::Lookahead.to_string(), "lookahead");
        let error = read(b"(?=a)", Flags::default()).expect_err("refused");
        assert_eq!(error.to_string(), "lookahead at byte 0");
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn an_anchored_read_matches_only_where_the_search_begins() {
        let flags = Flags {
            anchored: true,
            ..Flags::DEFAULT
        };
        assert_eq!(found(b"b", flags, b"ab"), Searched::Unmatched);
        assert_eq!(found(b"a", flags, b"ab"), Searched::Matched(1));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn word_boundaries_are_ascii_s() {
        assert!(matches(br"\bfoo\b", b"a foo."));
        assert!(!matches(br"\bfoo\b", b"afoo"));
        assert!(matches(br"\Bfoo", b"afoo"));
        assert!(matches(br"\bfoo", b"\xe9foo"));
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn rules_of_et_open_read_as_written() {
        let patterns: [&[u8]; 4] = [
            br"^\/(?:[A-Za-z]+\d?\/)?\?q=[A-Za-z0-9+/\x25]{10}",
            br"^[a-z]{2,8}\x3d[A-F0-9]{16}$",
            br"\x2ephp\?id=\d+&ver=[0-9.]+$",
            br"^(?:GET|POST)\s+\/[^\r\n]*?\.(?:exe|dll|scr)\b",
        ];
        for pattern in patterns {
            assert!(
                read(pattern, CASELESS).is_ok(),
                "{}",
                String::from_utf8_lossy(pattern)
            );
        }
        assert_eq!(
            found(
                br"\x2ephp\?id=\d+&ver=[0-9.]+$",
                Flags::default(),
                b"/a.php?id=12&ver=1.2"
            ),
            Searched::Matched(20)
        );
    }
}

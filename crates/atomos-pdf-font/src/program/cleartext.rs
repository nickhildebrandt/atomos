// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The values of a Type 1 program's clear text (Adobe Type 1 Font Format,
//! version 1.1, chapter 2; Adobe Technical Note 5014 for the CID-keyed
//! form) that `skrifa`'s reader holds in 16.16 fixed point or sizes an
//! allocation by, read by atomos's PostScript lexer before `skrifa` is
//! given the program, and a program whose values that reader cannot hold
//! refused, so that no font program in a document aborts the engine
//! (decision 0254 section 1; `skrifa`, with `read-fonts` under it, stays a
//! foreign library, D-20261227-1953).
//!
//! Facts of `read-fonts` 0.47.0, the reader `skrifa` 0.50.0 reads a Type 1
//! program with: a real number of `/FontMatrix` is read in 16.16 fixed
//! point scaled by a thousand, and one of `/FontBBox`, `/WeightVector`,
//! `/BlendDesignPositions` and `/BlendDesignMap` as written
//! (`src/ps/type1.rs:1851`, `:2060`, `:2075`, `:2086`, `:2122`, `:2149`;
//! `src/ps/type1/cid.rs:93`, `:131`); the fraction is added to the whole
//! part without a check (`src/ps/type1.rs:2416`), so that a value whose
//! fraction carries it past 32,767 overflows, which the shipped profile
//! (`overflow-checks = true`, `panic = "abort"`) turns into the end of the
//! process -- `/FontMatrix [32.768 0 0 0.001 0 0]` is one (attack-r30,
//! finding attack-r30-2). And a CID-keyed program has room reserved for
//! each CID its `/CIDCount` states before any is read
//! (`src/ps/type1/cid.rs:201`), some 32 bytes a CID, one byte of its data
//! enough to state one.
//!
//! The guard reads every value of those keys wherever the key stands
//! ([`refusal`]): each value -- an integer or a real, and a run of regular
//! characters whose leading digits that reader takes as one
//! ([`leading_number`]) -- is held within 32,767 at the scale it is read
//! at, the largest whole number 16.16 holds, a fraction past it refused
//! too; a `/CIDCount` is held to an integer within
//! [`MOST_CIDS`]. A value the lexer cannot read is refused too, for that
//! reader reads on where atomos's lexer stops, and so is one that holds a
//! token by which the two would part (`hides`): the lexer and the reader
//! split a program's bytes into the same runs, and part only there. A
//! refused program's font is substituted and said, as every program
//! `skrifa` cannot read is (`FontProgramBroken`).
//!
//! What the guard does not see, and why it need not: the private
//! dictionary behind `eexec`, from which that reader takes no value it
//! holds in 16.16 (`lenIV`, `/Subrs` and `/CharStrings` alone,
//! `src/ps/type1.rs:202-229`). What it cannot bound -- the reader's own
//! work on an `/Encoding` of many names and a program of many glyphs, and
//! the drawing of a glyph -- lies inside the foreign library, bounded by
//! the helper's processor limit and its request's cancellation. A
//! CID-keyed program's `/FDArray` has room for its dictionaries reserved
//! by its count, which the reader bounds by the program's length
//! (`src/ps/type1/cid.rs:122-128`): some seven bytes a byte, the cost of
//! reading any program of that length.

use atomos_budget::{Budget, Limits};
use atomos_pdf_syntax::postscript::{Error as LexError, Lexer, Name, Number, Procedure, Token};

/// The largest magnitude a value of the keys of 16.16 is held to, at the
/// scale it is read at: the largest whole number 16.16 fixed point holds.
/// A fraction past it is refused too, though the reader overflows only
/// where it rounds to a whole unit (from about 32,767.999993): a bound
/// read off the reader's rounding would hold only for its present code.
pub(crate) const MOST_FIXED: f64 = 32_767.0;

/// The most CIDs a CID-keyed program may state: CIDs 0 to 65,535,
/// atomos's own bound, the one CIDFont and `CMap` programs carry in
/// practice. ISO 32000-2 section 9.7.2 lets an implementation limit a
/// CID's maximum; Annex C, Table C.1 records the earlier editions'
/// recommendation of 65,535. The room reserved for them all is some two
/// megabytes.
pub(crate) const MOST_CIDS: i32 = 65_536;

/// The work the guard may spend for each kilobyte of a program, beside
/// [`WORK_ANY_PROGRAM`]: a unit for each key's value it reads, and the
/// lexer's unit for each kilobyte it reads and each procedure. A program's
/// keys and values are read in a few units; a program that nests its keys
/// inside each other's values, so that each read reads the rest again,
/// spends it.
const WORK_A_KILOBYTE: u64 = 8;

/// The work the guard may spend on any program, however short.
const WORK_ANY_PROGRAM: u64 = 64;

/// The tokens of a `/FontMatrix`: the six numbers of the matrix.
const MATRIX_NUMBERS: usize = 6;

/// A key of the clear text whose value the guard reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    /// `/FontMatrix`, read scaled by a thousand.
    FontMatrix,
    /// `/FontBBox`.
    FontBBox,
    /// `/WeightVector`.
    WeightVector,
    /// `/BlendDesignPositions`.
    BlendDesignPositions,
    /// `/BlendDesignMap`.
    BlendDesignMap,
    /// `/CIDCount`.
    CidCount,
}

impl Key {
    /// Every key, in the order the guard looks for them.
    const ALL: [Self; 6] = [
        Self::FontMatrix,
        Self::FontBBox,
        Self::WeightVector,
        Self::BlendDesignPositions,
        Self::BlendDesignMap,
        Self::CidCount,
    ];

    /// The key's name, without its slash.
    fn name(self) -> &'static [u8] {
        match self {
            Self::FontMatrix => b"FontMatrix",
            Self::FontBBox => b"FontBBox",
            Self::WeightVector => b"WeightVector",
            Self::BlendDesignPositions => b"BlendDesignPositions",
            Self::BlendDesignMap => b"BlendDesignMap",
            Self::CidCount => b"CIDCount",
        }
    }

    /// The power of ten the reader scales the key's values by.
    fn scale(self) -> f64 {
        match self {
            Self::FontMatrix => 1_000.0,
            _ => 1.0,
        }
    }
}

/// Why a Type 1 program's clear text is refused, each cause a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A value of the key lies past the bound the reader holds it to:
    /// [`MOST_FIXED`] at its scale, or a `/CIDCount` past [`MOST_CIDS`].
    PastBound(Key),
    /// A value of the key is a token the lexer cannot read.
    Unread(Key),
    /// Reading the keys' values spent the guard's work: the keys stand
    /// inside each other's values.
    Laborious,
}

impl Refusal {
    /// The refusal's words, the cause the font's diagnostic says, naming
    /// nothing of the document.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::PastBound(Key::FontMatrix) => {
                "its Type 1 program's /FontMatrix holds a value 16.16 fixed point cannot hold at a thousand times its size"
            }
            Self::PastBound(Key::FontBBox) => {
                "its Type 1 program's /FontBBox holds a value 16.16 fixed point cannot hold"
            }
            Self::PastBound(Key::WeightVector) => {
                "its Type 1 program's /WeightVector holds a value 16.16 fixed point cannot hold"
            }
            Self::PastBound(Key::BlendDesignPositions) => {
                "its Type 1 program's /BlendDesignPositions holds a value 16.16 fixed point cannot hold"
            }
            Self::PastBound(Key::BlendDesignMap) => {
                "its Type 1 program's /BlendDesignMap holds a value 16.16 fixed point cannot hold"
            }
            Self::Unread(Key::FontMatrix) => {
                "its Type 1 program's /FontMatrix holds a token atomos cannot read as its reader does"
            }
            Self::Unread(Key::FontBBox) => {
                "its Type 1 program's /FontBBox holds a token atomos cannot read as its reader does"
            }
            Self::Unread(Key::WeightVector) => {
                "its Type 1 program's /WeightVector holds a token atomos cannot read as its reader does"
            }
            Self::Unread(Key::BlendDesignPositions) => {
                "its Type 1 program's /BlendDesignPositions holds a token atomos cannot read as its reader does"
            }
            Self::Unread(Key::BlendDesignMap) => {
                "its Type 1 program's /BlendDesignMap holds a token atomos cannot read as its reader does"
            }
            Self::Unread(Key::CidCount) => {
                "its Type 1 program's /CIDCount holds a token atomos cannot read as its reader does"
            }
            Self::PastBound(Key::CidCount) => {
                "its CID-keyed Type 1 program's /CIDCount states a count outside 0 to 65536 CIDs"
            }
            Self::Laborious => {
                "its Type 1 program's keys and values ask more work than its length allows"
            }
        }
    }
}

/// Why the program in `program`, a Type 1 program as `skrifa` names one,
/// is refused before `skrifa` reads it; none where every value of the
/// guard's keys is one the reader holds.
///
/// A key is found wherever its literal name stands -- in a string, a
/// comment or the cipher too, and inside another's value --, so that no
/// reading of the clear text the reader makes finds a key the guard passed
/// over; a key found where the reader would not look is held all the
/// same, which no real program's values meet. The work is bounded by the
/// program's length ([`WORK_A_KILOBYTE`]).
pub(crate) fn refusal(program: &[u8]) -> Option<Refusal> {
    let kilobytes = u64::try_from(program.len() / 1024).unwrap_or(u64::MAX);
    let budget = Budget::new(Limits {
        bytes: 0,
        work: kilobytes
            .saturating_add(1)
            .saturating_mul(WORK_A_KILOBYTE)
            .saturating_add(WORK_ANY_PROGRAM),
    });
    program
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .find_map(|(at, _)| {
            let rest = program.get(at + 1..).unwrap_or_default();
            let key = Key::ALL
                .into_iter()
                .find(|key| rest.starts_with(key.name()))?;
            let mut lexer = Lexer::new(program.get(at..).unwrap_or_default(), &budget);
            // The literal name the lexer reads there is the key's alone
            // where the name ends with it.
            if !matches!(
                lexer.read(),
                Ok(Some(Token::Name(name))) if name.is_literal() && name.as_bytes() == key.name()
            ) {
                return None;
            }
            if budget.spend(1).is_err() {
                return Some(Refusal::Laborious);
            }
            held(key, &mut lexer, &budget).err()
        })
}

/// Holds the value after `key`, where `lexer` stands, as the reader reads
/// it.
fn held(key: Key, lexer: &mut Lexer<'_>, budget: &Budget) -> Result<(), Refusal> {
    match key {
        Key::FontMatrix => matrix(lexer, budget),
        // An integer within the bound alone: the reader reads an integer
        // of forms the lexer reads as a name (`16#+4000000`, a sign after
        // the radix), so that any other token is refused.
        Key::CidCount => match next(key, lexer)? {
            None => Ok(()),
            Some(Token::Number(Number::Integer(count))) if (0..=MOST_CIDS).contains(&count) => {
                Ok(())
            }
            // A number past `i32` is a real to the lexer.
            Some(Token::Number(count))
                if !(0.0..=f64::from(MOST_CIDS)).contains(&count.as_f64()) =>
            {
                Err(Refusal::PastBound(key))
            }
            Some(_) => Err(Refusal::Unread(key)),
        },
        _ => every(key, lexer, budget),
    }
}

/// Holds a `/FontMatrix`: the first six tokens of the array or the
/// procedure after it, each a number to its first token that is none, as
/// the reader reads the matrix.
fn matrix(lexer: &mut Lexer<'_>, budget: &Budget) -> Result<(), Refusal> {
    let key = Key::FontMatrix;
    let mut inner;
    let numbers = match next(key, lexer)? {
        Some(token) if is_mark(&token, b"[") => lexer,
        Some(Token::Procedure(procedure)) => {
            inner = procedure.tokens(budget);
            &mut inner
        }
        _ => return Ok(()),
    };
    for _ in 0..MATRIX_NUMBERS {
        let Some(value) = next(key, numbers)?.as_ref().and_then(value) else {
            return Ok(());
        };
        hold(key, value)?;
    }
    Ok(())
}

/// Holds every number of the value after `key`: an array to the `]` that
/// closes it, a procedure whole, or the numbers that follow one another
/// there -- every value the reader may read of it, and no fewer.
fn every(key: Key, lexer: &mut Lexer<'_>, budget: &Budget) -> Result<(), Refusal> {
    match next(key, lexer)? {
        Some(token) if is_mark(&token, b"[") => array(key, lexer, budget),
        Some(Token::Procedure(procedure)) => procedures(key, procedure, budget),
        Some(token) => {
            let mut token = Some(token);
            while let Some(value) = token.as_ref().and_then(value) {
                hold(key, value)?;
                token = next(key, lexer)?;
            }
            Ok(())
        }
        None => Ok(()),
    }
}

/// Holds every number of an array whose `[` `lexer` has read, to the `]`
/// that closes it -- the procedures inside it whole -- or to the input's
/// end.
fn array(key: Key, lexer: &mut Lexer<'_>, budget: &Budget) -> Result<(), Refusal> {
    let mut depth = 1_usize;
    while let Some(token) = next(key, lexer)? {
        if is_mark(&token, b"[") {
            depth += 1;
        } else if is_mark(&token, b"]") {
            depth -= 1;
            if depth == 0 {
                return Ok(());
            }
        } else if let Token::Procedure(procedure) = token {
            procedures(key, procedure, budget)?;
        } else if hides(&token) {
            return Err(Refusal::Unread(key));
        } else if let Some(value) = value(&token) {
            hold(key, value)?;
        }
    }
    Ok(())
}

/// Holds every number of `procedure` and of the procedures inside it,
/// each read by a lexer of its own on a stack -- no deeper than the
/// lexer's nesting, which the procedure kept to when it was read.
fn procedures(key: Key, procedure: Procedure<'_>, budget: &Budget) -> Result<(), Refusal> {
    let mut stack = vec![procedure.tokens(budget)];
    while let Some(lexer) = stack.last_mut() {
        match next(key, lexer)? {
            None => {
                stack.pop();
            }
            Some(Token::Procedure(inner)) => stack.push(inner.tokens(budget)),
            Some(token) if hides(&token) => return Err(Refusal::Unread(key)),
            Some(token) => {
                if let Some(value) = value(&token) {
                    hold(key, value)?;
                }
            }
        }
    }
    Ok(())
}

/// The next token of `lexer` but the dictionary marks `<<` and `>>`, which
/// the reader steps over as no token; a lexer's refusal is the guard's.
fn next<'a>(key: Key, lexer: &mut Lexer<'a>) -> Result<Option<Token<'a>>, Refusal> {
    loop {
        match lexer.read() {
            Ok(Some(token)) if is_mark(&token, b"<<") || is_mark(&token, b">>") => {}
            Ok(token) => return Ok(token),
            Err(LexError::Range { .. }) => return Err(Refusal::PastBound(key)),
            Err(LexError::Stopped { .. }) => return Err(Refusal::Laborious),
            Err(_) => return Err(Refusal::Unread(key)),
        }
    }
}

/// Whether `token` is the executable name `mark`: an array's or a
/// dictionary's mark.
fn is_mark(token: &Token<'_>, mark: &[u8]) -> bool {
    matches!(token, Token::Name(name) if is_executable(name) && name.as_bytes() == mark)
}

/// Whether `token`, inside a value, may hide from the lexer what the
/// reader reads there: a string, whose ASCII base-85 form the reader does
/// not know (its procedures end where a `%` or `(` inside one says), and
/// the `RD` or `-|` after which the reader takes the integer before it as
/// a count of bytes it passes over (`read-fonts` 0.47.0
/// `src/ps/type1.rs:1619-1637`, `:1722-1748`). No value of 16.16 holds
/// either.
fn hides(token: &Token<'_>) -> bool {
    matches!(token, Token::String(_)) || is_mark(token, b"RD") || is_mark(token, b"-|")
}

/// Whether `name` was written with no slash.
fn is_executable(name: &Name<'_>) -> bool {
    !name.is_literal() && !name.is_immediate()
}

/// The number `token` is to the reader: a number's value, and the value
/// of the leading digits of a run of regular characters the lexer reads
/// as a name; none for any other token.
fn value(token: &Token<'_>) -> Option<f64> {
    match token {
        Token::Number(number) => Some(number.as_f64()),
        Token::Name(name) if is_executable(name) => leading_number(name.as_bytes()),
        _ => None,
    }
}

/// Holds `value` of `key` within [`MOST_FIXED`] at the key's scale. The
/// bound is divided by the scale, not the value multiplied by it: both
/// the value and the quotient are the nearest `f64` to their decimal, so
/// a value written at the bound, `32.767` at a thousand times its size,
/// is held, where its product, `32767.000000000004`, is past it.
fn hold(key: Key, value: f64) -> Result<(), Refusal> {
    if value.abs() <= MOST_FIXED / key.scale() {
        Ok(())
    } else {
        Err(Refusal::PastBound(key))
    }
}

/// The number the leading characters of `run`, a run of regular
/// characters, give the reader, which reads a real from the left as far as
/// its form goes (`read-fonts` 0.47.0 `src/ps/type1.rs:2324-2416`): one
/// sign, digits, a point and digits, an `e` and an integer, the rest of
/// the run ignored; a second sign after the first is zero, as the reader
/// reads it. None where the reader reads no number there -- a whole part
/// or an exponent that is no integer, a run that begins with none of
/// these. A value past `f64`'s range is infinite, and so past every bound.
pub(crate) fn leading_number(run: &[u8]) -> Option<f64> {
    let (negative, unsigned) = match run.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, run),
    };
    if matches!(unsigned.first(), Some(b'-' | b'+')) && unsigned.len() < run.len() {
        return Some(0.0);
    }
    // The whole part runs over digits and minus signs, and is an integer
    // only where it is digits alone; a run that begins with a point has
    // none.
    let (whole, rest) = if unsigned.first() == Some(&b'.') {
        (&b""[..], unsigned)
    } else {
        let (whole, rest) = unsigned.split_at(integer_end(unsigned));
        if whole.is_empty() || !whole.iter().all(u8::is_ascii_digit) {
            return None;
        }
        (whole, rest)
    };
    let (fraction, rest) = match rest.split_first() {
        Some((b'.', after)) => {
            let end = after
                .iter()
                .position(|byte| !byte.is_ascii_digit())
                .unwrap_or(after.len());
            after.split_at(end)
        }
        _ => (&b""[..], rest),
    };
    let exponent = match rest.split_first() {
        // Digits and minus signs alone, which no reading of them as text
        // can fail.
        Some((b'e' | b'E', after)) => String::from_utf8_lossy(after.get(..integer_end(after))?)
            .parse::<i64>()
            .ok()?,
        _ => 0,
    };
    let digits = |part: &[u8]| {
        if part.is_empty() {
            "0".to_owned()
        } else {
            String::from_utf8_lossy(part).into_owned()
        }
    };
    let magnitude = format!("{}.{}e{exponent}", digits(whole), digits(fraction))
        .parse::<f64>()
        .ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

/// Where the run of digits and minus signs at the start of `bytes` ends:
/// the reader's integer, which it reads to its first other character.
fn integer_end(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .position(|byte| !byte.is_ascii_digit() && *byte != b'-')
        .unwrap_or(bytes.len())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{Key, Refusal, leading_number, refusal};
    use crate::font::FontData;

    /// A Type 1 program in its PFA form whose clear text holds `clear`
    /// between its header and `eexec`, and whose cipher is four bytes: a
    /// program `skrifa`'s reader reads its clear text's keys of, and then
    /// refuses for its missing `/CharStrings`.
    fn program(clear: &str) -> Vec<u8> {
        format!("%!PS-AdobeFont-1.0: X 001.000\n{clear}\ncurrentfile eexec\n0000").into_bytes()
    }

    /// Verifies: REQ-PDF-249, REQ-PDF-46. Technique: boundary (the six
    /// numbers of a matrix at and past 32,767 at a thousand times their
    /// size, integers and reals; a seventh number past them) and
    /// equivalence partitioning (an array, a procedure, the dictionary
    /// marks the reader steps over, a run whose leading digits are a
    /// number). Oracle: specification (`read-fonts` 0.47.0
    /// `src/ps/type1.rs:1835-1851`: the first six tokens after `[` or of a
    /// procedure, each scaled by a thousand into 16.16, whose largest whole
    /// number is 32,767), attack-r30's file (`32.768` aborts the process).
    #[test]
    fn a_matrix_the_reader_cannot_hold_is_refused_and_one_it_holds_passes() {
        let held = |matrix: &str| refusal(&program(&format!("/FontMatrix {matrix} readonly def")));
        let past = Some(Refusal::PastBound(Key::FontMatrix));
        for kept in [
            "[0.001 0 0 0.001 0 0]",
            "[32.767 0 0 -32.767 0 0]",
            "[32 0 0 1 0 0]",
            "{0.001 0 0 0.001 0 0}",
            // A seventh number is no part of the matrix.
            "[0.001 0 0 0.001 0 0 40000]",
            "[+- -- 0 0.001 0 0]",
            // The reader stops at its first token that is no number, but
            // reads a run of two signs as zero.
            "[/x 32.768 0 0 0.001 0 0]",
            "[0.001 (0) 32.768 0.001 0 0]",
        ] {
            assert_eq!(held(kept), None, "{kept}");
        }
        for refused in [
            "[32.768 0 0 0.001 0 0]",
            "[+- 32.768 0 0.001 0 0]",
            "[-+x 0 0 0.001 0 32.768]",
            "[0 0 0 -32.7671 0 0]",
            "[33 0 0 0.001 0 0]",
            "{0.001 0 0 0.001 0 32.768}",
            "<< [0.001 >> 0 0 32.768 0 0]",
            "[0.001 0 0 0.001 32.768x 0]",
            "[0.001 0 0 0.001 0 1e5]",
            "[0.001 0 0 0.001 0 16#FFFF]",
        ] {
            assert_eq!(held(refused), past, "{refused}");
        }
    }

    /// Verifies: REQ-PDF-249, REQ-PDF-46. Technique: equivalence
    /// partitioning (each key of 16.16 at its scale of one, in each form its
    /// value takes: an array, a procedure of masters, numbers that follow
    /// the key bare) and boundary (32,767 and past). Oracle: specification
    /// (`read-fonts` 0.47.0 `src/ps/type1.rs:2030-2160`: every number of
    /// those values is read into 16.16 as written).
    #[test]
    fn every_value_of_a_key_of_16_16_is_held_within_its_bound() {
        for (key, kept, refused) in [
            (
                Key::FontBBox,
                "/FontBBox {-168 -218 1000 898} readonly def",
                "/FontBBox {-168 -218 32767.5 898} readonly def",
            ),
            (
                Key::FontBBox,
                "/FontBBox {{-55 -112} {-261 -262} {424 1156} {811 970}} def",
                "/FontBBox [[-55 -112] [-261 -262] [424 1156] [811 32768.25]] def",
            ),
            (
                Key::WeightVector,
                "/WeightVector [0.75 0.25] def",
                "/WeightVector 0.75 32767.9 def",
            ),
            (
                Key::BlendDesignPositions,
                "/BlendDesignPositions [[0] [1]] def",
                "/BlendDesignPositions [[0] [-32767.01]] def",
            ),
            (
                Key::BlendDesignMap,
                "/BlendDesignMap [[[50 0] [1450 1]]] def",
                "/BlendDesignMap [[[50 0] [1450 32767.999]]] def",
            ),
        ] {
            assert_eq!(refusal(&program(kept)), None, "{kept}");
            assert_eq!(
                refusal(&program(refused)),
                Some(Refusal::PastBound(key)),
                "{refused}"
            );
        }
        // A number of a scale of one may be as large as a matrix's may not.
        assert_eq!(refusal(&program("/FontBBox [0 0 32767 32767] def")), None);
    }

    /// Verifies: REQ-PDF-249, REQ-PDF-46. Technique: boundary (65,536 CIDs
    /// and one more; a count past 32 bits). Oracle: specification (atomos's
    /// own bound of CIDs 0 to 65,535, which ISO 32000-2 section 9.7.2 lets
    /// an implementation set and Annex C, Table C.1 records as the earlier
    /// editions' recommendation; `read-fonts` 0.47.0
    /// `src/ps/type1/cid.rs:201` reserves room for each CID stated).
    #[test]
    fn a_cid_count_past_atomos_s_bound_of_cids_is_refused() {
        let held = |count: &str| refusal(&program(&format!("/CIDCount {count} def")));
        assert_eq!(held("65536"), None);
        assert_eq!(held("1"), None);
        for refused in ["65537", "4294967296", "67108864"] {
            assert_eq!(
                held(refused),
                Some(Refusal::PastBound(Key::CidCount)),
                "{refused}"
            );
        }
        // An integer alone: a sign after a radix, which the reader reads
        // as an integer and the lexer as a name, a real and a negative
        // count are refused.
        for (unread, why) in [
            ("16#+4000000", Refusal::Unread(Key::CidCount)),
            ("65536.0", Refusal::Unread(Key::CidCount)),
            ("-1", Refusal::PastBound(Key::CidCount)),
        ] {
            assert_eq!(held(unread), Some(why), "{unread}");
        }
        assert_eq!(refusal(b"/CIDCount"), None);
    }

    /// Verifies: REQ-PDF-249. Technique: equivalence partitioning (a value
    /// the lexer cannot read, a number past `f64`'s range, a key inside a
    /// comment, a longer name that begins as a key, a value of no number,
    /// one the program's end cuts off, numbers among names and
    /// procedures). Oracle: specification
    /// (the reader reads on where atomos's lexer stops, so such a value is
    /// refused; a key is found wherever its literal name stands; a name is
    /// the key's only where it ends with it).
    #[test]
    fn a_key_is_found_wherever_its_name_stands_and_an_unreadable_value_refused() {
        assert_eq!(
            refusal(&program("/FontMatrix {32.767 0 0 0.001 0 0 )} def")),
            Some(Refusal::Unread(Key::FontMatrix))
        );
        assert_eq!(
            refusal(&program("/FontBBox [0 0 1e400 0] def")),
            Some(Refusal::PastBound(Key::FontBBox))
        );
        assert_eq!(
            refusal(&program("% /FontMatrix [32.768 0 0 0.001 0 0]")),
            Some(Refusal::PastBound(Key::FontMatrix))
        );
        assert_eq!(
            refusal(&program("/FontMatrixes [32.768 0 0 0.001 0 0] def")),
            None
        );
        assert_eq!(
            refusal(&program("//FontMatrix [32.768 0 0 0.001 0 0] def")),
            Some(Refusal::PastBound(Key::FontMatrix))
        );
        // A value of no number the reader reads, a value cut off by the
        // program's end, and numbers among other tokens are passed or
        // held as the reader reads them.
        for kept in [
            &b"/FontBBox"[..],
            b"/FontBBox [0 0 1000",
            b"/FontMatrix 5 def",
            b"/WeightVector 0.75 0.25 def",
            b"/FontBBox [{0 0} /s 1000 1000] def",
            b"/FontBBox {0 s 1000 1000} def",
        ] {
            assert_eq!(refusal(kept), None, "{}", String::from_utf8_lossy(kept));
        }
        assert_eq!(
            refusal(b"/FontBBox [{0 1 32768} 1000] def"),
            Some(Refusal::PastBound(Key::FontBBox))
        );
    }

    /// Verifies: REQ-PDF-249. Technique: fault-injection (attack-r30's
    /// overflow behind the tokens where the reader and the lexer part: an
    /// `RD` and a `-|` blob inside a box's component, which carries the
    /// reader past the `]` the lexer closes it with; an ASCII base-85
    /// string inside a procedure, whose `%` the reader takes for a comment;
    /// a string among an array's numbers). Oracle: specification
    /// (`read-fonts` 0.47.0 `src/ps/type1.rs:1619-1637`, `:1722-1748`,
    /// `:2054-2057`: past each, the reader reads `32.768e3` into 16.16;
    /// the guard refuses the value that holds the token).
    #[test]
    fn a_value_that_holds_a_token_the_reader_reads_otherwise_is_refused() {
        let unread = Some(Refusal::Unread(Key::FontBBox));
        for hidden in [
            &b"/FontBBox [[0 1 RD ]] 32.768e3 0 0] def"[..],
            b"/FontBBox [[0 1 -| ]] 32.768e3 0 0] def",
            b"/FontBBox [[0 { <~%~> ( \n } ] 32.768e3 0 0 ) } ] 0 0 0] def",
            b"/FontBBox [0 0 (x) 1000] def",
            b"/FontBBox {0 0 <41> 1000} def",
        ] {
            assert_eq!(
                refusal(hidden),
                unread,
                "{}",
                String::from_utf8_lossy(hidden)
            );
        }
    }

    /// Verifies: REQ-PDF-249, REQ-PDF-5. Technique: boundary (keys nested
    /// inside each other's values, four of them and ten thousand; keys one
    /// after another, fifty and a thousand). Oracle:
    /// specification (the guard's work is bounded by the program's length:
    /// eight units a kilobyte and 64, each key a unit and each kilobyte
    /// read a unit).
    #[test]
    fn keys_inside_each_other_s_values_spend_the_work_the_program_s_length_allows() {
        let nested = |depth: usize| {
            let mut clear = "/FontBBox [".repeat(depth);
            clear.push_str("0 0 1000 1000");
            clear.push_str(&"]".repeat(depth));
            refusal(&program(&clear))
        };
        assert_eq!(nested(4), None);
        assert_eq!(nested(10_000), Some(Refusal::Laborious));
        // Keys one after another spend a unit each: a thousand in 12 KB
        // pass the 168 units its length allows.
        assert_eq!(
            refusal(&program(&"/FontBBox 1 ".repeat(1_000))),
            Some(Refusal::Laborious)
        );
        assert_eq!(refusal(&program(&"/FontBBox 1 ".repeat(50))), None);
    }

    /// Verifies: REQ-PDF-249. Technique: equivalence partitioning (each
    /// part of a real the reader reads from the left, and each way it reads
    /// none). Oracle: specification (`read-fonts` 0.47.0
    /// `src/ps/type1.rs:2324-2416`: one sign, a whole part of digits, a
    /// fraction, an exponent that is an integer; the rest of the run
    /// ignored).
    #[test]
    fn the_leading_number_of_a_run_is_read_as_the_reader_reads_it() {
        for (run, read) in [
            (&b"32.768x"[..], Some(32.768)),
            (b"+5", Some(5.0)),
            (b"-.5", Some(-0.5)),
            (b".", Some(0.0)),
            (b"1e3x", Some(1_000.0)),
            (b"1E-2", Some(0.01)),
            (b"25-", None),
            (b"5-3", None),
            (b"--5", Some(0.0)),
            (b"+-", Some(0.0)),
            (b"-+9.5", Some(0.0)),
            (b"+", None),
            (b"1e", None),
            (b"1.5e+3", None),
            (b"def", None),
        ] {
            assert_eq!(
                leading_number(run),
                read,
                "{}",
                String::from_utf8_lossy(run)
            );
        }
        assert_eq!(leading_number(b"1e400"), Some(f64::INFINITY));
    }

    /// Verifies: REQ-PDF-249. Technique: partition (each refusal). Oracle:
    /// specification (CONTRIBUTING section 6: each cause in words of its
    /// own, naming nothing of the document).
    #[test]
    fn each_refusal_says_its_key_and_cause() {
        let words: Vec<&str> = [
            Key::FontMatrix,
            Key::FontBBox,
            Key::WeightVector,
            Key::BlendDesignPositions,
            Key::BlendDesignMap,
            Key::CidCount,
        ]
        .into_iter()
        .flat_map(|key| [Refusal::PastBound(key), Refusal::Unread(key)])
        .chain([Refusal::Laborious])
        .map(Refusal::words)
        .collect();
        assert_eq!(
            words,
            [
                "its Type 1 program's /FontMatrix holds a value 16.16 fixed point cannot hold at a thousand times its size",
                "its Type 1 program's /FontMatrix holds a token atomos cannot read as its reader does",
                "its Type 1 program's /FontBBox holds a value 16.16 fixed point cannot hold",
                "its Type 1 program's /FontBBox holds a token atomos cannot read as its reader does",
                "its Type 1 program's /WeightVector holds a value 16.16 fixed point cannot hold",
                "its Type 1 program's /WeightVector holds a token atomos cannot read as its reader does",
                "its Type 1 program's /BlendDesignPositions holds a value 16.16 fixed point cannot hold",
                "its Type 1 program's /BlendDesignPositions holds a token atomos cannot read as its reader does",
                "its Type 1 program's /BlendDesignMap holds a value 16.16 fixed point cannot hold",
                "its Type 1 program's /BlendDesignMap holds a token atomos cannot read as its reader does",
                "its CID-keyed Type 1 program's /CIDCount states a count outside 0 to 65536 CIDs",
                "its Type 1 program's /CIDCount holds a token atomos cannot read as its reader does",
                "its Type 1 program's keys and values ask more work than its length allows",
            ]
        );
    }

    /// A number near the edge of 16.16 at a scale of one or a thousand:
    /// its sign -- none, one, or two, which the reader reads as zero --,
    /// whole part, fraction's digits and exponent, as text.
    fn edge_number() -> impl Strategy<Value = String> {
        let sign = prop_oneof![
            3 => Just(""),
            2 => Just("-"),
            1 => Just("+"),
            1 => Just("+-"),
            1 => Just("--"),
        ];
        let whole = prop_oneof![
            32_760_u32..32_770,
            30_u32..35,
            0_u32..3,
            Just(32_767),
            0_u32..70_000,
        ];
        let fraction = prop_oneof![
            Just(String::new()),
            "9{1,14}",
            "[0-9]{1,14}",
            "99999[0-9]{0,9}",
            "76[0-9]{1,6}",
        ];
        let exponent = prop_oneof![
            4 => Just(String::new()),
            1 => (-6_i32..6).prop_map(|exponent| format!("e{exponent}")),
            1 => Just("e1001".to_owned()),
        ];
        (sign, whole, fraction, exponent).prop_map(|(sign, whole, fraction, exponent)| {
            if fraction.is_empty() {
                format!("{sign}{whole}.{exponent}")
            } else {
                format!("{sign}{whole}.{fraction}{exponent}")
            }
        })
    }

    /// Whether `number`, as [`edge_number`] writes it, is past 32,767 at a
    /// scale of ten to the `scale`, read as the decimal it is written as;
    /// none where it lies past the bound by less than a part in ten to the
    /// ten, where the nearest `f64` to it may be the bound itself.
    fn decimal_past(number: &str, scale: i32) -> Option<bool> {
        if number.starts_with("+-") || number.starts_with("--") {
            return Some(false);
        }
        let unsigned = number.trim_start_matches(['-', '+']);
        let (mantissa, exponent) = unsigned
            .split_once('e')
            .map_or((unsigned, 0), |(mantissa, exponent)| {
                (mantissa, exponent.parse::<i32>().unwrap())
            });
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = format!("{whole}{fraction}");
        let digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            return Some(false);
        }
        // The value is `digits` times ten to `shift`, of `places` whole
        // digits.
        let shift = exponent + scale - i32::try_from(fraction.len()).unwrap();
        let places = i32::try_from(digits.len()).unwrap() + shift;
        if places != 5 {
            return Some(places > 5);
        }
        let padded = format!("{digits:0<5}");
        let (whole, rest) = padded.split_at(5);
        let rest = rest.trim_end_matches('0');
        match whole.parse::<u32>().unwrap().cmp(&32_767) {
            std::cmp::Ordering::Equal if rest.is_empty() => Some(false),
            std::cmp::Ordering::Equal if rest.starts_with("0000000000") => None,
            ordering => Some(ordering.is_ge()),
        }
    }

    /// Verifies: REQ-PDF-249. Technique: equivalence partitioning (each
    /// kind of number the property test's oracle is given: zero, two
    /// signs, the bound itself, a hair past it, a part in ten to the
    /// seven past it, each scale, an exponent past 1000, fewer whole
    /// digits). Oracle: arithmetic (each written decimal against 32,767 at
    /// its scale, digit by digit).
    #[test]
    fn the_oracle_reads_each_number_as_the_decimal_it_is_written_as() {
        for (number, scale, past) in [
            ("0.", 0, Some(false)),
            ("-0.000e1001", 0, Some(false)),
            ("+-32768.", 0, Some(false)),
            ("32767.", 0, Some(false)),
            ("32767.000000000001", 0, None),
            ("32767.0000001", 0, Some(true)),
            ("32.767", 3, Some(false)),
            ("32.768", 3, Some(true)),
            ("3.2768e1", 3, Some(true)),
            ("1.e1001", 0, Some(true)),
            ("9999.9", 0, Some(false)),
        ] {
            assert_eq!(decimal_past(number, scale), past, "{number} at {scale}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PDF-249, REQ-PDF-46. Technique: property-based
        /// (numbers at 16.16's edge at each scale: whole parts about 32,767
        /// and 32, fractions of up to fourteen digits, nines among them,
        /// exponents, one sign or two). Oracle: `skrifa`'s reader itself,
        /// built with its overflow checked as the shipped profile checks
        /// it: a program the guard passes is read without a panic; and the
        /// value's decimal, read digit by digit: the guard refuses exactly
        /// a value past 32,767 at its scale, either way within a part in
        /// ten to the ten above it.
        #[test]
        fn every_number_at_the_edge_is_refused_past_its_bound_and_read_within_it(
            number in edge_number(),
            matrix in any::<bool>(),
        ) {
            let (clear, key, scale) = if matrix {
                (format!("/FontMatrix [0.001 0 0 0.001 0 {number}] readonly def"), Key::FontMatrix, 3)
            } else {
                (format!("/FontBBox [0 0 {number} 1000] readonly def"), Key::FontBBox, 0)
            };
            let bytes = program(&clear);
            let refused = refusal(&bytes);
            match decimal_past(&number, scale) {
                Some(past) => prop_assert_eq!(refused, past.then_some(Refusal::PastBound(key))),
                None => prop_assert!(matches!(refused, None | Some(Refusal::PastBound(_)))),
            }
            if refused.is_none() {
                // Read whole, its clear text's values held in 16.16; the
                // program then has no glyphs to read, and is none.
                let data: FontData = Arc::new(bytes);
                let _ = skrifa::Font::new(data, 0);
            }
        }
    }
}

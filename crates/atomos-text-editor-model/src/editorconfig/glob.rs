// SPDX-License-Identifier: GPL-3.0-or-later

//! A section name of an `.editorconfig` file, read as the glob it is
//! (the `EditorConfig` specification 0.17.2, "Glob Expressions"), and
//! matched against a path.
//!
//! | Glob | Matches |
//! | --- | --- |
//! | `*` | any characters but `/` |
//! | `**` | any characters |
//! | `?` | one character but `/` |
//! | `[seq]`, `[!seq]` | one character but `/` of `seq`, or not of it; `a-z` a range |
//! | `{s1,s2,s3}` | any of the globs, which may nest; `{s1}` is literal |
//! | `{num1..num2}` | an integer from `num1` to `num2` |
//! | `\c` | the character `c` itself |
//!
//! A glob with a `/` is matched against the path from the directory of the
//! `.editorconfig` file, its leading `/` taken off; one without is matched
//! against the end of the path at any level below it, as if `**/` stood
//! before it. A `/**/` matches one `/` or any directories between two, and
//! `**/` at the start of a glob with a `/` no directory or any.
//!
//! Where the specification is silent, this reader does as the C core
//! (`editorconfig-core-c`) and its test suite have it:
//!
//! - a `[` without its `]`, or whose brackets hold a `/`, is the character
//!   `[` itself; a `]` right after `[` or `[!` is one of the set, as in a
//!   POSIX bracket expression; a range whose end comes before its start
//!   matches nothing; `^` negates nothing;
//! - a `{` without its `}` is the character `{` itself, and so are a `{`
//!   whose braces hold no `,` and its `}`, while what stands between them
//!   is still a glob;
//! - `{num1..num2}` matches an integer written without a sign but `-` and
//!   without leading noughts (`060` is not 60), from `num1` to `num2` both
//!   included, and nothing where `num1` is greater; a bound beyond 64 bits
//!   makes the braces literal;
//! - a `\` at the end is the character `\` itself.
//!
//! A glob is read into a program of a few instructions per character and
//! matched by a Thompson simulation of it, which follows every way the
//! glob can match at once: the work is the path's length times the
//! program's, however the stars, braces and ranges are combined -- a
//! numeric range is matched over at most 20 characters, never expanded --
//! and a glob's length is bounded ([`MAXIMUM_LENGTH`]), and so is how deep
//! its braces nest ([`MAXIMUM_NESTING`]).

/// The longest section name, in characters, a glob is read of: the 1024
/// the specification asks every core to take, and no more, since the work
/// of matching grows with it.
pub const MAXIMUM_LENGTH: usize = 1024;

/// How deep braces may nest in a glob.
pub const MAXIMUM_NESTING: usize = 32;

/// The most characters an integer of 64 bits is written with: a minus and
/// nineteen digits.
const MAXIMUM_NUMBER_LENGTH: usize = 20;

/// The most digits a bound of a numeric range may have and still fit 64
/// bits whatever they are.
const MAXIMUM_BOUND_DIGITS: usize = 18;

/// A glob, read and ready to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    /// Whether it is matched from the directory alone: it holds a `/`.
    anchored: bool,
    /// The instructions, the last of them `Match`.
    program: Vec<Instruction>,
}

atomos_error::error! {
    /// Why a section name is no glob this reader takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is longer than [`MAXIMUM_LENGTH`].
        #[error("the glob is {length} characters long, longer than the {maximum} a glob may be")]
        TooLong {
            /// Its length.
            length: usize,
            /// The longest a glob may be.
            maximum: usize,
        },
        /// Its braces nest deeper than [`MAXIMUM_NESTING`].
        #[error("the glob's braces nest deeper than {maximum}")]
        TooDeep {
            /// The deepest they may nest.
            maximum: usize,
        },
    }
}

/// A section name read as a glob.
///
/// # Errors
///
/// [`Error::TooLong`] and [`Error::TooDeep`], where it is beyond the
/// bounds; every other text is a glob.
pub fn read(name: &str) -> Result<Glob, Error> {
    let characters: Vec<char> = name.chars().collect();
    if characters.len() > MAXIMUM_LENGTH {
        return Err(Error::TooLong {
            length: characters.len(),
            maximum: MAXIMUM_LENGTH,
        });
    }
    let anchored = characters.contains(&'/');
    let mut start = usize::from(characters.first() == Some(&'/'));
    let mut nodes = Vec::new();
    if anchored && characters[start..].starts_with(&['*', '*', '/']) {
        nodes.push(Node::Directories);
        start += 3;
    }
    nodes.extend(sequence(&characters[start..], 0)?);
    let mut program = Vec::new();
    compile(&nodes, &mut program);
    program.push(Instruction::Match);
    Ok(Glob { anchored, program })
}

impl Glob {
    /// Whether the glob matches a path from the directory of its
    /// `.editorconfig` file, its parts divided by `/`.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        let characters: Vec<char> = path.chars().collect();
        let mut ring: Vec<Threads> = (0..=MAXIMUM_NUMBER_LENGTH)
            .map(|_| Threads::new(self.program.len()))
            .collect();
        let size = ring.len();
        let mut stack = Vec::new();
        ring[0].add(&self.program, 0, &mut stack);
        let mut position = 0;
        loop {
            let slot = position % size;
            if !self.anchored && position > 0 && characters[position - 1] == '/' {
                ring[slot].add(&self.program, 0, &mut stack);
            }
            if position == characters.len() {
                return ring[slot].contains(self.program.len() - 1);
            }
            let current = std::mem::take(&mut ring[slot]);
            for &counter in &current.dense {
                for end in self.ends(counter, &characters, position) {
                    ring[end % size].add(&self.program, counter + 1, &mut stack);
                }
            }
            ring[slot] = current.cleared();
            position += 1;
        }
    }

    /// The number of instructions the glob was read into, which the work
    /// of matching a path is proportional to.
    #[must_use]
    pub fn instructions(&self) -> usize {
        self.program.len()
    }

    /// Where the instruction at `counter` may take the match from
    /// `position`: the next position where it consumes the character
    /// there, every end of an integer in range for a numeric range,
    /// nowhere otherwise.
    fn ends(&self, counter: usize, characters: &[char], position: usize) -> Vec<usize> {
        let character = characters[position];
        let consumes = match &self.program[counter] {
            Instruction::Character(expected) => *expected == character,
            Instruction::AnyButSeparator => character != '/',
            Instruction::Any => true,
            Instruction::Class { negated, members } => {
                character != '/'
                    && members.iter().any(|member| member.contains(character)) != *negated
            }
            Instruction::Number { low, high } => {
                return number_ends(characters, position, *low, *high);
            }
            Instruction::Split(..) | Instruction::Jump(_) | Instruction::Match => false,
        };
        if consumes {
            vec![position + 1]
        } else {
            Vec::new()
        }
    }
}

/// The positions after `position` at which an integer from `low` to
/// `high` ends, written as `{num1..num2}` takes one: a `-` only before a
/// number other than nought, no leading nought.
fn number_ends(characters: &[char], position: usize, low: i64, high: i64) -> Vec<usize> {
    let rest = &characters[position..];
    let negative = rest.first() == Some(&'-');
    let digits = &rest[usize::from(negative)..];
    let length = digits
        .iter()
        .take(MAXIMUM_NUMBER_LENGTH)
        .take_while(|character| character.is_ascii_digit())
        .count();
    let mut ends = Vec::new();
    let mut value: i64 = 0;
    for (index, digit) in digits[..length].iter().enumerate() {
        if index == 1 && digits[0] == '0' {
            break;
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(i64::from(digit.to_digit(10).unwrap_or(0))))
        else {
            break;
        };
        value = next;
        let signed = if negative { -value } else { value };
        if (low..=high).contains(&signed) && !(negative && value == 0) {
            ends.push(position + usize::from(negative) + index + 1);
        }
    }
    ends
}

/// A piece of a glob, read before it is compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    /// The character itself.
    Character(char),
    /// `?`.
    AnyButSeparator,
    /// `*`.
    Star,
    /// `**`.
    DoubleStar,
    /// What `**/` matches after a `/` or at the start of a glob with a
    /// `/`: nothing, or any characters and a `/`.
    Directories,
    /// `[seq]` or `[!seq]`.
    Class {
        /// Whether it is `[!seq]`.
        negated: bool,
        /// What `seq` holds.
        members: Vec<Member>,
    },
    /// `{num1..num2}`.
    Number {
        /// `num1`.
        low: i64,
        /// `num2`.
        high: i64,
    },
    /// `{s1,s2,...}`.
    Alternatives(Vec<Vec<Node>>),
}

/// One member of a bracket expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Member {
    /// One character.
    Character(char),
    /// The characters from the first to the second, both included.
    Range(char, char),
}

impl Member {
    /// Whether it holds the character.
    fn contains(self, character: char) -> bool {
        match self {
            Self::Character(member) => member == character,
            Self::Range(first, last) => (first..=last).contains(&character),
        }
    }
}

/// An instruction of the program a glob is compiled into.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Instruction {
    /// Consume this character.
    Character(char),
    /// Consume a character but `/`.
    AnyButSeparator,
    /// Consume any character.
    Any,
    /// Consume a character but `/` that is, or is not, in the set.
    Class {
        /// Whether a character not in the set is consumed.
        negated: bool,
        /// The set.
        members: Vec<Member>,
    },
    /// Consume an integer from `low` to `high`.
    Number {
        /// The least integer.
        low: i64,
        /// The greatest integer.
        high: i64,
    },
    /// Go on at both instructions.
    Split(usize, usize),
    /// Go on at the instruction.
    Jump(usize),
    /// The glob has matched, where the path ends here.
    Match,
}

/// The nodes of a run of characters, braces `depth` deep.
fn sequence(characters: &[char], depth: usize) -> Result<Vec<Node>, Error> {
    if depth > MAXIMUM_NESTING {
        return Err(Error::TooDeep {
            maximum: MAXIMUM_NESTING,
        });
    }
    let mut nodes = Vec::new();
    let mut at = 0;
    while at < characters.len() {
        let rest = &characters[at..];
        match rest[0] {
            '\\' if rest.len() > 1 => {
                nodes.push(Node::Character(rest[1]));
                at += 2;
            }
            '?' => {
                nodes.push(Node::AnyButSeparator);
                at += 1;
            }
            '*' if rest.get(1) == Some(&'*') => {
                nodes.push(Node::DoubleStar);
                at += 2;
            }
            '*' => {
                nodes.push(Node::Star);
                at += 1;
            }
            '/' if rest[1..].starts_with(&['*', '*', '/']) => {
                nodes.extend([Node::Character('/'), Node::Directories]);
                at += 4;
            }
            '[' => {
                let (node, length) = bracket(rest);
                nodes.push(node);
                at += length;
            }
            '{' => {
                if let Some(close) = closing_brace(rest) {
                    nodes.extend(braces(&rest[1..close], depth)?);
                    at += close + 1;
                } else {
                    nodes.push(Node::Character('{'));
                    at += 1;
                }
            }
            character => {
                nodes.push(Node::Character(character));
                at += 1;
            }
        }
    }
    Ok(nodes)
}

/// A bracket expression at the start of `characters`, or the character
/// `[` where it is none; and how many characters it took.
fn bracket(characters: &[char]) -> (Node, usize) {
    let negated = characters.get(1) == Some(&'!');
    let first = 1 + usize::from(negated);
    let mut at = first;
    let mut close = None;
    while at < characters.len() {
        match characters[at] {
            '\\' => at += 2,
            ']' if at > first => {
                close = Some(at);
                break;
            }
            _ => at += 1,
        }
    }
    let Some(close) = close else {
        return (Node::Character('['), 1);
    };
    let inside = &characters[first..close];
    if inside.contains(&'/') {
        return (Node::Character('['), 1);
    }
    let mut members = Vec::new();
    let mut at = 0;
    while at < inside.len() {
        let (start, after) = member_character(inside, at);
        if inside.get(after) == Some(&'-') && after + 1 < inside.len() {
            let (end, after_end) = member_character(inside, after + 1);
            members.push(Member::Range(start, end));
            at = after_end;
        } else {
            members.push(Member::Character(start));
            at = after;
        }
    }
    (Node::Class { negated, members }, close + 1)
}

/// The character of a bracket expression at `at`, a `\` taking the one
/// after it as itself, and where the next begins.
fn member_character(inside: &[char], at: usize) -> (char, usize) {
    match inside.get(at..at + 2) {
        Some(['\\', escaped]) => (*escaped, at + 2),
        _ => (inside[at], at + 1),
    }
}

/// Where the `}` that closes the `{` at the start of `characters` stands,
/// braces between counted and a `\` taking the character after it.
fn closing_brace(characters: &[char]) -> Option<usize> {
    let mut depth = 0_usize;
    let mut at = 0;
    while at < characters.len() {
        match characters[at] {
            '\\' => at += 1,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// The nodes of what stands between a `{` and its `}`: a numeric range,
/// alternatives where a `,` divides it, and itself between a literal `{`
/// and `}` otherwise.
fn braces(inside: &[char], depth: usize) -> Result<Vec<Node>, Error> {
    if let Some((low, high)) = numeric_range(inside) {
        return Ok(vec![Node::Number { low, high }]);
    }
    let parts = alternatives(inside);
    if parts.len() > 1 {
        let alternatives = parts
            .into_iter()
            .map(|part| sequence(part, depth + 1))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(vec![Node::Alternatives(alternatives)]);
    }
    let mut nodes = vec![Node::Character('{')];
    nodes.extend(sequence(inside, depth + 1)?);
    nodes.push(Node::Character('}'));
    Ok(nodes)
}

/// The parts a `,` outside inner braces divides a brace's content into, a
/// `\` taking the character after it.
fn alternatives(inside: &[char]) -> Vec<&[char]> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    let mut at = 0;
    while at < inside.len() {
        match inside[at] {
            '\\' => at += 1,
            '{' => depth += 1,
            '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&inside[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(&inside[start..]);
    parts
}

/// The bounds of `num1..num2`, each an integer with an optional sign and
/// at most eighteen digits.
fn numeric_range(inside: &[char]) -> Option<(i64, i64)> {
    let text: String = inside.iter().collect();
    let (low, high) = text.split_once("..")?;
    Some((bound(low)?, bound(high)?))
}

/// One bound of a numeric range.
fn bound(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty()
        || digits.len() > MAXIMUM_BOUND_DIGITS
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// The instructions of nodes, appended to a program.
fn compile(nodes: &[Node], program: &mut Vec<Instruction>) {
    for node in nodes {
        match node {
            Node::Character(character) => program.push(Instruction::Character(*character)),
            Node::AnyButSeparator => program.push(Instruction::AnyButSeparator),
            Node::Star => repeat(program, Instruction::AnyButSeparator),
            Node::DoubleStar => repeat(program, Instruction::Any),
            Node::Directories => {
                let start = program.len();
                program.push(Instruction::Split(start + 1, start + 5));
                repeat(program, Instruction::Any);
                program.push(Instruction::Character('/'));
            }
            Node::Class { negated, members } => program.push(Instruction::Class {
                negated: *negated,
                members: members.clone(),
            }),
            Node::Number { low, high } => program.push(Instruction::Number {
                low: *low,
                high: *high,
            }),
            Node::Alternatives(alternatives) => {
                let mut jumps = Vec::new();
                for (index, alternative) in alternatives.iter().enumerate() {
                    let split = program.len();
                    let last = index + 1 == alternatives.len();
                    if !last {
                        program.push(Instruction::Split(split + 1, 0));
                    }
                    compile(alternative, program);
                    if !last {
                        jumps.push(program.len());
                        program.push(Instruction::Jump(0));
                        program[split] = Instruction::Split(split + 1, program.len());
                    }
                }
                let end = program.len();
                for jump in jumps {
                    program[jump] = Instruction::Jump(end);
                }
            }
        }
    }
}

/// An instruction repeated none or more times: a split to it or past it,
/// it, and a jump back to the split.
fn repeat(program: &mut Vec<Instruction>, instruction: Instruction) {
    let split = program.len();
    program.extend([
        Instruction::Split(split + 1, split + 3),
        instruction,
        Instruction::Jump(split),
    ]);
}

/// The instructions a match stands at, at one position of the path: those
/// that consume, and `Match`, once each, in the order they were reached.
#[derive(Debug, Default)]
struct Threads {
    /// The instructions that consume, and `Match`.
    dense: Vec<usize>,
    /// Which instructions were reached, the jumps and splits among them.
    reached: Vec<bool>,
}

impl Threads {
    /// No thread, for a program of `length` instructions.
    fn new(length: usize) -> Self {
        Self {
            dense: Vec::new(),
            reached: vec![false; length],
        }
    }

    /// The instruction at `counter`, and every one its splits and jumps
    /// reach, followed without consuming.
    fn add(&mut self, program: &[Instruction], counter: usize, stack: &mut Vec<usize>) {
        stack.push(counter);
        while let Some(counter) = stack.pop() {
            if self.reached[counter] {
                continue;
            }
            self.reached[counter] = true;
            match program[counter] {
                Instruction::Split(first, second) => stack.extend([second, first]),
                Instruction::Jump(target) => stack.push(target),
                _ => self.dense.push(counter),
            }
        }
    }

    /// Whether the instruction at `counter` was reached.
    fn contains(&self, counter: usize) -> bool {
        self.reached[counter]
    }

    /// The same, emptied for another position.
    fn cleared(mut self) -> Self {
        self.dense.clear();
        self.reached.fill(false);
        self
    }
}

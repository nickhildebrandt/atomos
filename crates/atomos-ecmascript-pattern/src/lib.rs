// SPDX-License-Identifier: Apache-2.0

//! The regular expression a JSON Schema's `pattern` keyword holds:
//! ECMA-262's `Pattern` (section 22.2), as JSON Schema asks of every draft
//! the workspace reads -- draft 7 (validation, section 6.3.3) for
//! CycloneDX's schema, 2020-12 (validation, section 6.3.3; core, section
//! 6.4) for an `OpenAPI` 3.2 document's -- read in Unicode mode and matched
//! anywhere in the string unless it is anchored. It is the workspace's one
//! matcher of that dialect: `atomos-cyclonedx` and `atomos-openapi` both
//! read a schema's patterns by it, so that a pattern means one thing
//! wherever atomos holds a value to it, and that thing is what a client
//! generated from the schema in another language means by it.
//!
//! What is read is the part of the syntax the schemas atomos holds use,
//! with ECMA-262's meaning to the letter: alternatives, groups, the greedy
//! quantifiers (`*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`), the anchors `^` and
//! `$` outside multiline mode, `.`, character classes with ranges and
//! negation, the class escapes `\d`, `\w`, `\s` and their negations, and
//! the character escapes. ECMA-262 decides what each means where another
//! dialect differs: `.` matches no line terminator -- `\r`, U+2028 and
//! U+2029 as well as `\n` -- `\d` is the ASCII digits alone, and `\s` is
//! ECMA-262's white space and line terminators, U+FEFF among them. What it
//! does not read -- a back-reference, a lookaround, a lazy quantifier, a
//! word boundary, a property escape -- is refused by name, never read as
//! something else.
//!
//! A pattern is compiled to a program of a Thompson automaton and run as a
//! Pike machine: every place the program can be in is followed at once, so
//! a match takes time in proportion to the string's length times the
//! program's, and no pattern can make it take more (no backtracking). Each
//! place the machine reaches is a step the caller's [`Steps`] grant.
//!
//! ```
//! use atomos_ecmascript_pattern::{Pattern, Places};
//!
//! let pattern = Pattern::read("^[a-z][a-z0-9-]*$")?;
//! let mut places = Places::new();
//! let mut budget: u64 = 10_000;
//! assert_eq!(pattern.finds("atomos-pki", &mut budget, &mut places), Some(true));
//! assert_eq!(pattern.finds("9-lives", &mut budget, &mut places), Some(false));
//! // `\d` is ECMA-262's: the ASCII digits alone, no Arabic-Indic three.
//! let digit = Pattern::read("^\\d$")?;
//! assert_eq!(digit.finds("\u{663}", &mut budget, &mut places), Some(false));
//! // A back-reference is refused by name, never read as something else.
//! assert!(Pattern::read("(a)\\1").is_err());
//! # Ok::<(), atomos_ecmascript_pattern::Error>(())
//! ```

#![forbid(unsafe_code)]

/// How many instructions a compiled pattern may hold: a counted repetition
/// is written out, so `(a{1000}){1000}` would otherwise be a million.
/// CycloneDX's longest is under 400.
const PROGRAM_LIMIT: usize = 10_000;

/// The largest count a quantifier may give (`{n}`, `{n,m}`): a repetition
/// is written out. CycloneDX's largest is 128.
const REPETITION_LIMIT: u32 = 1_000;

/// How deeply groups may nest: the reader descends once per group.
const NESTING_LIMIT: usize = 32;

/// The steps a match may take, granted by its caller: a check's budget,
/// which its other work draws on too, or a count of its own.
pub trait Steps {
    /// Takes `count` steps; whether they were granted. Once a step is
    /// refused, no step is granted again.
    fn take(&mut self, count: u64) -> bool;
}

/// A count of steps left: no step granted past it, and a refusal spends
/// what was left, so that no step is granted after it.
impl Steps for u64 {
    fn take(&mut self, count: u64) -> bool {
        if count > *self {
            *self = 0;
            return false;
        }
        *self -= count;
        true
    }
}

atomos_error::error! {
    /// Why a pattern was refused.
    #[error("{what} at character {at}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// What was found, said for a person.
        pub what: &'static str,
        /// The character, counted from 0, where it was found.
        pub at: usize,
    }
}

/// A set of characters, as inclusive ranges in ascending order, none
/// overlapping or adjacent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Set(Vec<(char, char)>);

impl Set {
    /// The set of these ranges, put in order and joined.
    fn of(mut ranges: Vec<(char, char)>) -> Self {
        ranges.sort_unstable();
        let mut joined: Vec<(char, char)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            match joined.last_mut() {
                Some(last) if u32::from(low) <= u32::from(last.1).saturating_add(1) => {
                    last.1 = last.1.max(high);
                }
                _ => joined.push((low, high)),
            }
        }
        Self(joined)
    }

    /// Every character this set does not hold.
    fn complement(&self) -> Self {
        let mut ranges = Vec::with_capacity(self.0.len() + 1);
        let mut next = Some('\0');
        for &(low, high) in &self.0 {
            if let Some(from) = next
                && from < low
            {
                ranges.push((from, before(low)));
            }
            next = after(high);
        }
        if let Some(from) = next {
            ranges.push((from, char::MAX));
        }
        Self(ranges)
    }

    /// Whether `character` is in the set.
    fn holds(&self, character: char) -> bool {
        self.0
            .binary_search_by(|&(low, high)| {
                if high < character {
                    std::cmp::Ordering::Less
                } else if low > character {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

/// The character before `character`, the surrogates passed over; `character`
/// is never `'\0'` here, since a range below it exists.
fn before(character: char) -> char {
    let value = if u32::from(character) == 0xE000 {
        0xD7FF
    } else {
        u32::from(character) - 1
    };
    char::from_u32(value).unwrap_or(character)
}

/// The character after `character`, the surrogates passed over; none after
/// the last.
fn after(character: char) -> Option<char> {
    match u32::from(character) {
        0xD7FF => Some('\u{E000}'),
        value => char::from_u32(value + 1),
    }
}

/// ECMA-262's line terminators (section 12.3).
const LINE_TERMINATORS: [(char, char); 3] = [('\n', '\n'), ('\r', '\r'), ('\u{2028}', '\u{2029}')];

/// ECMA-262's `\s`: its white space (section 12.2: tab, vertical tab, form
/// feed, U+FEFF and Unicode's `Zs`) and its line terminators.
const WHITE_SPACE: [(char, char); 10] = [
    ('\t', '\r'),
    (' ', ' '),
    ('\u{A0}', '\u{A0}'),
    ('\u{1680}', '\u{1680}'),
    ('\u{2000}', '\u{200A}'),
    ('\u{2028}', '\u{2029}'),
    ('\u{202F}', '\u{202F}'),
    ('\u{205F}', '\u{205F}'),
    ('\u{3000}', '\u{3000}'),
    ('\u{FEFF}', '\u{FEFF}'),
];

/// One step of the program.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Instruction {
    /// Take one character of the set, or end this thread.
    Take(Set),
    /// Go on at both places.
    Split(usize, usize),
    /// Go on at the place.
    Jump(usize),
    /// Go on only at the start of the string.
    Start,
    /// Go on only at the end of the string.
    End,
    /// The pattern matched.
    Matched,
}

/// A part of a pattern, read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    /// One character of the set.
    Take(Set),
    /// The start of the string.
    Start,
    /// The end of the string.
    End,
    /// The parts one after another.
    Sequence(Vec<Node>),
    /// Any one of the parts.
    Alternatives(Vec<Node>),
    /// The part at least `least` times and at most `most`, as often as it
    /// can (no bound where `most` is none).
    Repeated {
        /// What is repeated.
        node: Box<Node>,
        /// The least number of times.
        least: u32,
        /// The most, if any.
        most: Option<u32>,
    },
}

/// A pattern, compiled, with the text it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The pattern as it is written.
    source: String,
    /// The program, its first instruction where every attempt starts.
    program: Vec<Instruction>,
}

impl Pattern {
    /// The pattern as it is written.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Reads `source` as ECMA-262 reads a pattern in Unicode mode.
    ///
    /// # Errors
    ///
    /// [`Error`] for syntax ECMA-262 refuses, or that this reader does
    /// not hold, and for a pattern whose program would be too long.
    pub fn read(source: &str) -> Result<Self, Error> {
        let mut reader = Reader {
            characters: source.chars().collect(),
            at: 0,
            depth: 0,
        };
        let node = reader.alternatives()?;
        // A disjunction stops at a `)` alone: a `|` it takes, and every other
        // character a term.
        if reader.at < reader.characters.len() {
            return Err(reader.refused("a `)` that closes no group"));
        }
        let mut program = Vec::new();
        compile(&node, &mut program, reader.characters.len())?;
        program.push(Instruction::Matched);
        Ok(Self {
            source: source.to_owned(),
            program,
        })
    }

    /// Whether the pattern matches somewhere in `text`, each place the
    /// machine reaches a step of `budget`; none where the budget runs out
    /// first.
    /// `places` is where the machine keeps the places it reaches: made
    /// once for a whole check, and grown to the longest program, so that a
    /// match costs what the machine does rather than the program's length.
    #[must_use]
    pub fn finds(&self, text: &str, budget: &mut impl Steps, places: &mut Places) -> Option<bool> {
        let characters: Vec<char> = text.chars().collect();
        let Places { current, next } = places;
        current.fit(self.program.len());
        next.fit(self.program.len());
        for at in 0..=characters.len() {
            // A new attempt starts at every place: the match may be anywhere.
            if self.follow(current, 0, at, characters.len(), budget)? {
                return Some(true);
            }
            let Some(&character) = characters.get(at) else {
                break;
            };
            next.clear();
            for &place in &current.listed {
                if let Instruction::Take(set) = &self.program[place]
                    && set.holds(character)
                    && self.follow(next, place + 1, at + 1, characters.len(), budget)?
                {
                    return Some(true);
                }
            }
            std::mem::swap(current, next);
        }
        Some(false)
    }

    /// Adds `place` and every place it reaches without taking a character
    /// to `threads`; whether one of them is the match, none where `budget`
    /// runs out first.
    fn follow(
        &self,
        threads: &mut Threads,
        place: usize,
        at: usize,
        length: usize,
        budget: &mut impl Steps,
    ) -> Option<bool> {
        let mut pending = vec![place];
        while let Some(place) = pending.pop() {
            if !threads.mark(place) {
                continue;
            }
            if !budget.take(1) {
                return None;
            }
            match &self.program[place] {
                Instruction::Take(_) => threads.listed.push(place),
                Instruction::Split(first, second) => {
                    // The first is taken first: pushed last.
                    pending.push(*second);
                    pending.push(*first);
                }
                Instruction::Jump(to) => pending.push(*to),
                Instruction::Start => {
                    if at == 0 {
                        pending.push(place + 1);
                    }
                }
                Instruction::End => {
                    if at == length {
                        pending.push(place + 1);
                    }
                }
                Instruction::Matched => return Some(true),
            }
        }
        Some(false)
    }
}

/// The places of a pattern machine's two steps, the current and the next:
/// made once for a whole check, and used by every pattern of it.
#[derive(Debug, Default)]
pub struct Places {
    /// The step the machine is at.
    current: Threads,
    /// The step it goes to.
    next: Threads,
}

impl Places {
    /// None reached, for programs of any length.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// The places a step of the machine is at: listed once each.
#[derive(Debug, Default)]
struct Threads {
    /// The places that take a character, in the order they were reached.
    listed: Vec<usize>,
    /// Which places this step has reached.
    reached: Vec<bool>,
    /// The places this step has reached, to forget them in as many steps
    /// as were taken rather than the program's length.
    marked: Vec<usize>,
}

impl Threads {
    /// Every place forgotten, and room for a program of `length`
    /// instructions: grown where it is longer than any before.
    fn fit(&mut self, length: usize) {
        self.clear();
        if self.reached.len() < length {
            self.reached.resize(length, false);
        }
    }

    /// Every place forgotten.
    fn clear(&mut self) {
        self.listed.clear();
        for place in self.marked.drain(..) {
            self.reached[place] = false;
        }
    }

    /// Marks `place` reached; whether it was not before.
    fn mark(&mut self, place: usize) -> bool {
        let new = !std::mem::replace(&mut self.reached[place], true);
        if new {
            self.marked.push(place);
        }
        new
    }
}

/// Writes `node`'s instructions after `program`'s.
fn compile(node: &Node, program: &mut Vec<Instruction>, length: usize) -> Result<(), Error> {
    if program.len() > PROGRAM_LIMIT {
        return Err(Error {
            what: "a pattern whose program would be too long",
            at: length,
        });
    }
    match node {
        Node::Take(set) => program.push(Instruction::Take(set.clone())),
        Node::Start => program.push(Instruction::Start),
        Node::End => program.push(Instruction::End),
        Node::Sequence(nodes) => {
            for node in nodes {
                compile(node, program, length)?;
            }
        }
        Node::Alternatives(nodes) => {
            // Split to the first and the rest; every one jumps to the end.
            let mut jumps = Vec::new();
            for (index, node) in nodes.iter().enumerate() {
                let split = (index + 1 < nodes.len()).then(|| {
                    program.push(Instruction::Split(program.len() + 1, 0));
                    program.len() - 1
                });
                compile(node, program, length)?;
                if let Some(split) = split {
                    program.push(Instruction::Jump(0));
                    jumps.push(program.len() - 1);
                    program[split] = Instruction::Split(split + 1, program.len());
                }
            }
            let end = program.len();
            for jump in jumps {
                program[jump] = Instruction::Jump(end);
            }
        }
        Node::Repeated { node, least, most } => {
            for _ in 0..*least {
                compile(node, program, length)?;
            }
            match most {
                None => {
                    // L: split(body, out); body; jump L; out:
                    let split = program.len();
                    program.push(Instruction::Split(split + 1, 0));
                    compile(node, program, length)?;
                    program.push(Instruction::Jump(split));
                    program[split] = Instruction::Split(split + 1, program.len());
                }
                Some(most) => {
                    let mut splits = Vec::new();
                    for _ in *least..*most {
                        splits.push(program.len());
                        program.push(Instruction::Split(program.len() + 1, 0));
                        compile(node, program, length)?;
                    }
                    let end = program.len();
                    for split in splits {
                        program[split] = Instruction::Split(split + 1, end);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The reader of a pattern's characters.
struct Reader {
    /// The pattern.
    characters: Vec<char>,
    /// Where the next character is.
    at: usize,
    /// How many groups are open.
    depth: usize,
}

impl Reader {
    /// Refused for `what`, at the current place.
    fn refused(&self, what: &'static str) -> Error {
        Error { what, at: self.at }
    }

    /// The next character, not taken.
    fn peek(&self) -> Option<char> {
        self.characters.get(self.at).copied()
    }

    /// The next character, taken.
    fn take(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.at += 1;
        Some(character)
    }

    /// Takes `character` if it is next; whether it was.
    fn taken(&mut self, character: char) -> bool {
        let next = self.peek() == Some(character);
        if next {
            self.at += 1;
        }
        next
    }

    /// A disjunction: alternatives apart by `|`.
    fn alternatives(&mut self) -> Result<Node, Error> {
        let mut alternatives = vec![self.sequence()?];
        while self.taken('|') {
            alternatives.push(self.sequence()?);
        }
        Ok(if alternatives.len() == 1 {
            alternatives.remove(0)
        } else {
            Node::Alternatives(alternatives)
        })
    }

    /// An alternative: terms up to a `|`, a `)` or the end.
    fn sequence(&mut self) -> Result<Node, Error> {
        let mut terms = Vec::new();
        while let Some(character) = self.peek() {
            if character == '|' || character == ')' {
                break;
            }
            self.at += 1;
            terms.push(self.term(character)?);
        }
        Ok(Node::Sequence(terms))
    }

    /// A term, its first character taken: an assertion, or an atom and its
    /// quantifier.
    fn term(&mut self, character: char) -> Result<Node, Error> {
        let atom = match character {
            '^' => return Ok(Node::Start),
            '$' => return Ok(Node::End),
            character => self.atom(character)?,
        };
        let (least, most) = match self.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => {
                let start = self.at;
                self.at += 1;
                let bounds = self.bounds(start)?;
                self.at -= 1;
                bounds
            }
            _ => return Ok(atom),
        };
        self.at += 1;
        if self.peek() == Some('?') {
            return Err(self.refused("a lazy quantifier, which this reader does not hold"));
        }
        if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
            return Err(self.refused("a quantifier after a quantifier"));
        }
        Ok(Node::Repeated {
            node: Box::new(atom),
            least,
            most,
        })
    }

    /// `n}`, `n,}` or `n,m}` after a `{` at `start`; the reader is left on
    /// the closing brace.
    fn bounds(&mut self, start: usize) -> Result<(u32, Option<u32>), Error> {
        let no_quantifier = Error {
            what: "a `{` that begins no quantifier",
            at: start,
        };
        // ECMA-262 takes any count; this reader writes a repetition out,
        // and so holds none above its own limit.
        let counted = |number: u64| {
            u32::try_from(number)
                .ok()
                .filter(|number| *number <= REPETITION_LIMIT)
                .ok_or(Error {
                    what: "a count above 1,000, which this reader does not write out",
                    at: start,
                })
        };
        let least = counted(self.number().ok_or(no_quantifier.clone())?)?;
        let most = if self.taken(',') {
            if self.peek() == Some('}') {
                None
            } else {
                Some(counted(self.number().ok_or(no_quantifier.clone())?)?)
            }
        } else {
            Some(least)
        };
        if self.peek() != Some('}') {
            return Err(no_quantifier);
        }
        self.at += 1;
        if most.is_some_and(|most| most < least) {
            return Err(Error {
                what: "a quantifier whose bounds are out of order",
                at: start,
            });
        }
        Ok((least, most))
    }

    /// Decimal digits, as a number (`u64::MAX` for any larger); none where
    /// there is no digit.
    fn number(&mut self) -> Option<u64> {
        let start = self.at;
        while self
            .peek()
            .is_some_and(|character| character.is_ascii_digit())
        {
            self.at += 1;
        }
        if start == self.at {
            return None;
        }
        Some(
            self.characters[start..self.at]
                .iter()
                .filter_map(|digit| digit.to_digit(10))
                .fold(0, |number: u64, digit| {
                    number.saturating_mul(10).saturating_add(u64::from(digit))
                }),
        )
    }

    /// An atom, its first character taken: a character, `.`, an escape, a
    /// class or a group.
    fn atom(&mut self, character: char) -> Result<Node, Error> {
        match character {
            '.' => Ok(Node::Take(Set::of(LINE_TERMINATORS.to_vec()).complement())),
            '\\' => self.escape(false).map(Node::Take),
            '[' => self.class().map(Node::Take),
            '(' => self.group(),
            '*' | '+' | '?' => {
                self.at -= 1;
                Err(self.refused("a quantifier with nothing to repeat"))
            }
            '{' | '}' | ']' => {
                self.at -= 1;
                Err(self.refused("a lone brace or bracket, which Unicode mode refuses"))
            }
            character => Ok(Node::Take(Set::of(vec![(character, character)]))),
        }
    }

    /// A group, after its `(`.
    fn group(&mut self) -> Result<Node, Error> {
        if self.taken('?') && !self.taken(':') {
            self.at -= 1;
            return Err(
                self.refused("a lookaround or named group, which this reader does not hold")
            );
        }
        self.depth += 1;
        if self.depth > NESTING_LIMIT {
            return Err(self.refused("groups nested too deeply"));
        }
        let node = self.alternatives()?;
        self.depth -= 1;
        if !self.taken(')') {
            return Err(self.refused("a group that is not closed"));
        }
        Ok(node)
    }

    /// A character class, after its `[`.
    fn class(&mut self) -> Result<Set, Error> {
        let negated = self.taken('^');
        let mut ranges = Vec::new();
        loop {
            let Some(character) = self.take() else {
                return Err(self.refused("a class that is not closed"));
            };
            if character == ']' {
                break;
            }
            let low = self.class_atom(character)?;
            if self.peek() == Some('-') && self.characters.get(self.at + 1) != Some(&']') {
                self.at += 1;
                let Some(next) = self.take() else {
                    return Err(self.refused("a class that is not closed"));
                };
                let high = self.class_atom(next)?;
                match (single(&low), single(&high)) {
                    (Some(low), Some(high)) if low <= high => ranges.push((low, high)),
                    (Some(_), Some(_)) => {
                        return Err(self.refused("a range whose ends are out of order"));
                    }
                    _ => {
                        return Err(self.refused(
                            "a range with a class escape at an end, which Unicode mode refuses",
                        ));
                    }
                }
            } else {
                ranges.extend(low.0);
            }
        }
        let set = Set::of(ranges);
        Ok(if negated { set.complement() } else { set })
    }

    /// The set one atom of a class stands for, its first character taken.
    fn class_atom(&mut self, character: char) -> Result<Set, Error> {
        if character == '\\' {
            self.escape(true)
        } else {
            Ok(Set::of(vec![(character, character)]))
        }
    }

    /// An escape, after its `\`; `in_class` where it is inside a class.
    fn escape(&mut self, in_class: bool) -> Result<Set, Error> {
        let Some(character) = self.take() else {
            return Err(self.refused("a `\\` at the end of the pattern"));
        };
        let one = |character: char| Ok(Set::of(vec![(character, character)]));
        match character {
            'd' => Ok(Set::of(vec![('0', '9')])),
            'D' => Ok(Set::of(vec![('0', '9')]).complement()),
            'w' => Ok(word()),
            'W' => Ok(word().complement()),
            's' => Ok(Set::of(WHITE_SPACE.to_vec())),
            'S' => Ok(Set::of(WHITE_SPACE.to_vec()).complement()),
            't' => one('\t'),
            'n' => one('\n'),
            'v' => one('\u{B}'),
            'f' => one('\u{C}'),
            'r' => one('\r'),
            'b' if in_class => one('\u{8}'),
            '-' if in_class => one('-'),
            '0' if !self.peek().is_some_and(|next| next.is_ascii_digit()) => one('\0'),
            'x' => self.hexadecimal(2).and_then(one),
            'u' => self.unicode().and_then(one),
            '^' | '$' | '\\' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            | '/' => one(character),
            _ => {
                self.at -= 1;
                Err(self.refused(
                    "an escape Unicode mode refuses, or one this reader does not hold \
                     (a back-reference, a word boundary, a property, a control letter)",
                ))
            }
        }
    }

    /// `\uXXXX` or `\u{X...}`, after its `u`.
    fn unicode(&mut self) -> Result<char, Error> {
        if self.taken('{') {
            let start = self.at;
            while self
                .peek()
                .is_some_and(|character| character.is_ascii_hexdigit())
            {
                self.at += 1;
            }
            let digits: String = self.characters[start..self.at].iter().collect();
            if digits.is_empty() || !self.taken('}') {
                return Err(self.refused("a `\\u{` escape that is not closed"));
            }
            return u32::from_str_radix(&digits, 16)
                .ok()
                .and_then(char::from_u32)
                .ok_or(self.refused("a `\\u{` escape that names no character"));
        }
        // A surrogate names no character alone, and a pair of them written
        // as two escapes is not read: no schema atomos holds writes one.
        self.hexadecimal(4)
    }

    /// `count` hexadecimal digits, as a character.
    fn hexadecimal(&mut self, count: usize) -> Result<char, Error> {
        let digits: String = self
            .characters
            .get(self.at..self.at + count)
            .ok_or(self.refused("an escape with too few hexadecimal digits"))?
            .iter()
            .collect();
        let value = u32::from_str_radix(&digits, 16)
            .ok()
            .filter(|_| digits.chars().all(|digit| digit.is_ascii_hexdigit()))
            .ok_or(self.refused("an escape with too few hexadecimal digits"))?;
        self.at += count;
        char::from_u32(value).ok_or(self.refused("a surrogate, which names no character alone"))
    }
}

/// `\w`'s set: ASCII letters, digits and `_` (ECMA-262 without the `i` flag).
fn word() -> Set {
    Set::of(vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')])
}

/// The one character `set` is, if it is one.
fn single(set: &Set) -> Option<char> {
    match set.0.as_slice() {
        [(low, high)] if low == high => Some(*low),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Error, Pattern, Places, Set, Steps};

    /// More steps than any pattern of these tests takes.
    const ENOUGH: u64 = 10_000_000;

    /// A pattern's verdict on a string, with all of a check's budget.
    trait Unbounded {
        /// Whether the pattern matches somewhere in `text`.
        fn matches(&self, text: &str) -> bool;
    }

    impl Unbounded for Pattern {
        fn matches(&self, text: &str) -> bool {
            let mut steps = ENOUGH;
            self.finds(text, &mut steps, &mut Places::new())
                .unwrap_or_else(|| panic!("{text:?} took more than the whole budget"))
        }
    }

    #[test]
    fn a_match_that_wants_more_steps_than_are_left_is_no_verdict() {
        let mut budget: u64 = ENOUGH;
        assert!(budget.take(ENOUGH - 10));
        assert_eq!(
            pattern("^a*b$").finds(&"a".repeat(64), &mut budget, &mut Places::new()),
            None
        );
        assert!(!budget.take(1), "a spent budget stays spent");
    }

    /// Technique: boundary of a count of steps. Oracle: the trait's
    /// contract -- a step past the count is refused, and the count is
    /// spent then.
    #[test]
    fn a_count_of_steps_grants_exactly_what_it_holds() {
        let mut steps: u64 = 3;
        assert!(steps.take(2));
        assert!(steps.take(1));
        assert!(!steps.take(1));
        let mut steps: u64 = 3;
        assert!(!steps.take(4), "more than is left");
        assert_eq!(steps, 0, "a refusal spends the rest");
        assert!(!steps.take(1), "no step after a refusal");
        assert!(steps.take(0), "taking none takes no step");
    }

    /// Technique: partition, the classes whose meaning ECMA-262 and other
    /// dialects (Rust's `regex`, PCRE in Unicode mode) differ in. Oracle:
    /// ECMA-262 section 22.2.2.9 (`\d` is `0-9`), 22.2.2.8 (`.` is no
    /// line terminator), 12.2 and 12.3 (white space and line terminators).
    #[test]
    fn the_classes_mean_what_ecma_262_says_where_other_dialects_differ() {
        assert!(
            !pattern("^\\d$").matches("\u{663}"),
            "an Arabic-Indic three is no \\d"
        );
        assert!(!pattern("^\\d$").matches("\u{FF13}"), "nor a fullwidth one");
        assert!(!pattern("^.$").matches("\r"));
        assert!(!pattern("^.$").matches("\u{2029}"));
        assert!(pattern("^\\s$").matches("\u{FEFF}"));
        assert!(
            !pattern("^\\s$").matches("\u{85}"),
            "NEL is no white space of ECMA-262's"
        );
        assert_eq!(pattern("^a+$").source(), "^a+$");
    }

    /// The pattern `source`, read, or the test fails saying why.
    fn pattern(source: &str) -> Pattern {
        Pattern::read(source)
            .unwrap_or_else(|refused| panic!("{source}: {}", atomos_error::said(&refused)))
    }

    /// What reading `source` was refused for.
    fn refusal(source: &str) -> Error {
        Pattern::read(source).map(|_| "read").expect_err(source)
    }

    #[test]
    fn every_pattern_of_cyclonedx_matches_what_it_describes() {
        let hash = pattern(
            "^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$",
        );
        assert!(hash.matches(&"ab".repeat(16)));
        assert!(hash.matches(&"AB".repeat(64)));
        assert!(
            !hash.matches(&"ab".repeat(17)),
            "34 digits is no length of a hash"
        );
        assert!(!hash.matches(&format!("{}g", "a".repeat(31))));
        let serial =
            pattern("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
        assert!(serial.matches("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"));
        assert!(!serial.matches("urn:uuid:not-one"));
        assert!(!serial.matches("urn:uuid:3E671687-395b-41f5-a30f-a58921a69b79"));
        let link = pattern(
            "^urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[1-9][0-9]*#.+$",
        );
        assert!(link.matches("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#component-1"));
        assert!(!link.matches("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/0#component-1"));
        assert!(
            !link.matches("urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#a\rb"),
            "`.` takes no line terminator"
        );
        let name = pattern("^[A-Za-z0-9][A-Za-z0-9\\-/.()\\s]{0,28}[A-Za-z0-9]$");
        assert!(name.matches("AES-128 (GCM)/v1"));
        assert!(name.matches("A\u{FEFF}B"), "ECMA-262's \\s holds U+FEFF");
        assert!(!name.matches("A"));
        assert!(!name.matches(&format!("A{}B", "x".repeat(29))));
        assert!(pattern("^([a-z]{2})(-[A-Z]{2})?$").matches("en-GB"));
        assert!(pattern("^([a-z]{2})(-[A-Z]{2})?$").matches("de"));
        assert!(!pattern("^([a-z]{2})(-[A-Z]{2})?$").matches("en-gb"));
        assert!(pattern("^CRE:[0-9]+-[0-9]+$").matches("CRE:123-456"));
        assert!(pattern("^[-+a-z0-9.]+/[-+a-z0-9.]+$").matches("application/vnd.cyclonedx+json"));
        assert!(pattern("^[A-Z]{2}$").matches("DE"));
    }

    #[test]
    fn a_pattern_matches_anywhere_unless_it_is_anchored() {
        assert!(pattern("b+").matches("abbbc"));
        assert!(!pattern("^b").matches("ab"));
        assert!(!pattern("a$").matches("ab"));
        assert!(pattern("").matches(""));
        assert!(pattern("x*").matches("anything"));
        assert!(
            !pattern("a$").matches("a\n"),
            "`$` is the end, not a line's"
        );
    }

    #[test]
    fn alternatives_groups_and_every_quantifier_mean_what_ecma_says() {
        assert!(pattern("^(ab|cd)+$").matches("abcdab"));
        assert!(!pattern("^(ab|cd)+$").matches("abc"));
        assert!(pattern("^(?:a|b|c)$").matches("c"));
        assert!(pattern("^a{2,}$").matches("aaaa"));
        assert!(!pattern("^a{2,}$").matches("a"));
        assert!(pattern("^a{2,3}$").matches("aaa"));
        assert!(!pattern("^a{2,3}$").matches("aaaa"));
        assert!(pattern("^a?b$").matches("b"));
        assert!(
            pattern("^(a*)*$").matches(&"a".repeat(64)),
            "no blow-up on nested stars"
        );
        assert!(!pattern("^(a*)*b$").matches(&"a".repeat(64)));
        assert!(pattern("^(|a)b$").matches("b"));
        assert!(pattern("^a|b$").matches("ax"), "`|` binds loosest");
        assert!(
            pattern("a|").matches("x"),
            "an empty alternative matches anywhere"
        );
    }

    #[test]
    fn classes_and_escapes_hold_the_characters_ecma_gives_them() {
        assert!(pattern("^[^a-c]$").matches("d"));
        assert!(!pattern("^[^a-c]$").matches("b"));
        assert!(pattern("^[\\d\\-]+$").matches("1-2"));
        assert!(pattern("^\\D\\W\\S$").matches("a-x"));
        assert!(!pattern("^\\w$").matches("\u{E9}"), "\\w is ASCII alone");
        assert!(pattern("^[a-]$").matches("-"));
        assert!(pattern("^[\\b]$").matches("\u{8}"));
        assert!(pattern("^\\t\\n\\v\\f\\r\\0$").matches("\t\n\u{B}\u{C}\r\0"));
        assert!(pattern("^\\x41\\u0042\\u{1F600}$").matches("AB\u{1F600}"));
        assert!(
            pattern("^\\^\\$\\\\\\.\\*\\+\\?\\(\\)\\[\\]\\{\\}\\|\\/$").matches("^$\\.*+?()[]{}|/")
        );
        assert!(
            pattern("^.$").matches("\u{1F600}"),
            "a character, not a code unit"
        );
        assert!(!pattern("^.$").matches("\u{2028}"));
        assert!(pattern("^\\s$").matches("\u{3000}"));
        assert!(pattern("^[^\\s]$").matches("x"));
        assert!(pattern("^[\\uD7FF-\\uE000]+$").matches("\u{D7FF}\u{E000}"));
    }

    #[test]
    fn syntax_ecma_refuses_or_this_reader_does_not_hold_is_refused_by_name() {
        for (source, what) in [
            ("(a", "a group that is not closed"),
            ("a)", "a `)` that closes no group"),
            ("[a", "a class that is not closed"),
            ("[a-", "a class that is not closed"),
            ("*a", "a quantifier with nothing to repeat"),
            ("a**", "a quantifier after a quantifier"),
            ("a*?", "a lazy quantifier, which this reader does not hold"),
            ("a{2", "a `{` that begins no quantifier"),
            ("a{,2}", "a `{` that begins no quantifier"),
            ("a{2,x}", "a `{` that begins no quantifier"),
            ("a{3,2}", "a quantifier whose bounds are out of order"),
            (
                "a{1001}",
                "a count above 1,000, which this reader does not write out",
            ),
            (
                "a{1,1001}",
                "a count above 1,000, which this reader does not write out",
            ),
            (
                "a{99999999999999999999999}",
                "a count above 1,000, which this reader does not write out",
            ),
            ("}", "a lone brace or bracket, which Unicode mode refuses"),
            ("[z-a]", "a range whose ends are out of order"),
            (
                "[\\d-z]",
                "a range with a class escape at an end, which Unicode mode refuses",
            ),
            (
                "(?=a)",
                "a lookaround or named group, which this reader does not hold",
            ),
            (
                "\\1",
                "an escape Unicode mode refuses, or one this reader does not hold (a back-reference, a word boundary, a property, a control letter)",
            ),
            ("\\", "a `\\` at the end of the pattern"),
            ("\\x4", "an escape with too few hexadecimal digits"),
            ("\\u00g0", "an escape with too few hexadecimal digits"),
            ("\\uD800", "a surrogate, which names no character alone"),
            ("\\u{110000}", "a `\\u{` escape that names no character"),
            ("\\u{41", "a `\\u{` escape that is not closed"),
            ("\\u{}", "a `\\u{` escape that is not closed"),
        ] {
            let refused = refusal(source);
            assert_eq!(refused.what, what, "{source}");
        }
        assert_eq!(refusal("ab{2,1}").at, 2, "said where it begins");
        assert_eq!(refusal(&"(".repeat(40)).what, "groups nested too deeply");
        assert_eq!(
            refusal("(a{1000}){1000}").what,
            "a pattern whose program would be too long"
        );
        assert!(refusal("x)").to_string().ends_with("at character 1"));
    }

    #[test]
    fn a_set_joins_its_ranges_and_its_complement_skips_the_surrogates() {
        let set = Set::of(vec![('c', 'd'), ('a', 'b'), ('x', 'x')]);
        assert_eq!(set.0, [('a', 'd'), ('x', 'x')]);
        let everything = Set::of(vec![]).complement();
        assert_eq!(everything.0, [('\0', char::MAX)]);
        assert_eq!(everything.complement().0, []);
        let around = Set::of(vec![('\u{D7FF}', '\u{D7FF}')]).complement();
        assert_eq!(around.0, [('\0', '\u{D7FE}'), ('\u{E000}', char::MAX)]);
        let after = Set::of(vec![('\u{E000}', '\u{E000}')]).complement();
        assert_eq!(after.0, [('\0', '\u{D7FF}'), ('\u{E001}', char::MAX)]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_literal_pattern_finds_exactly_where_the_text_contains_it(
            needle in "[a-c]{0,4}",
            haystack in "[a-c]{0,12}",
        ) {
            prop_assert_eq!(pattern(&needle).matches(&haystack), haystack.contains(&needle));
        }
    }
}

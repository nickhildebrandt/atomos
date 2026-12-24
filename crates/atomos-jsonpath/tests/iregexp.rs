// SPDX-License-Identifier: Apache-2.0

//! I-Regexp held to RFC 9485 itself: its grammar, read from the RFC's own
//! ABNF (`tests/fixtures/iregexp/iregexp.abnf`, section 3's Figure 1, a
//! Code Component under the IETF Trust's Revised BSD License, pinned by
//! `SHA256SUMS` beside it), both generates regexps -- each must be read,
//! but where a restriction the RFC or XML Schema adds to the grammar
//! refuses it -- and recognises texts mutated from them, each of which is
//! refused exactly where the grammar refuses it. What a regexp matches is
//! held to a matcher of the tests' own: the regular language the grammar's
//! derivation of the regexp says, as the set of places each part can end
//! at, over texts of characters whose General Categories are written here
//! from the Unicode Character Database 18.0.0. The RFC's own examples, and
//! the linear time section 8 asks of an implementation, close the file.
//!
//! The ABNF is read by RFC 5234's rules, with RFC 7405's `%s` for a
//! case-sensitive string: a rule's name in any case, a quoted string in
//! any case unless `%s`, `%x` values, ranges and concatenations, groups,
//! options and repetitions.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use atomos_jsonpath::iregexp::{LARGEST_PROGRAM, Regexp};
use atomos_jsonpath::{MOST_DEPTH, Query};
use proptest::prelude::*;
use serde_json::json;

use common::{pinned, sha256};

/// RFC 9485's grammar.
const GRAMMAR: &str = include_str!("fixtures/iregexp/iregexp.abnf");

/// Specification pin: the grammar is the one pinned.
#[test]
fn the_grammar_is_the_one_pinned() {
    let sums = include_str!("fixtures/iregexp/SHA256SUMS");
    assert_eq!(sha256(GRAMMAR.as_bytes()), pinned(sums, "iregexp.abnf"));
}

// The ABNF -----------------------------------------------------------------

/// An ABNF expression.
#[derive(Debug, Clone)]
enum Abnf {
    /// One of these.
    Alternatives(Vec<Abnf>),
    /// These, one after another.
    Sequence(Vec<Abnf>),
    /// This, from `least` to `most` times.
    Repeated {
        least: usize,
        most: Option<usize>,
        inner: Box<Abnf>,
    },
    /// A rule, by its name in lower case.
    Rule(String),
    /// These characters; in either case where not `sensitive`.
    Text { text: Vec<char>, sensitive: bool },
    /// One character of these code points.
    Range(u32, u32),
}

/// A grammar: its rules by their names in lower case.
type Grammar = BTreeMap<String, Abnf>;

/// The rules of an ABNF text.
fn grammar(text: &str) -> Grammar {
    let mut rules: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = uncommented(line);
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let last = rules
                .last_mut()
                .unwrap_or_else(|| panic!("{line}: no rule"));
            last.push(' ');
            last.push_str(line.trim());
        } else {
            rules.push(line.trim().to_owned());
        }
    }
    rules
        .iter()
        .map(|rule| {
            let (name, definition) = rule
                .split_once('=')
                .unwrap_or_else(|| panic!("{rule}: no '='"));
            let mut tokens = Tokens {
                chars: definition.chars().collect(),
                at: 0,
            };
            let expression = tokens.alternatives();
            assert!(tokens.done(), "{rule}: read to {}", tokens.at);
            (name.trim().to_lowercase(), expression)
        })
        .collect()
}

/// `line` without its comment: what follows a `;` outside quotes.
fn uncommented(line: &str) -> &str {
    let mut quoted = false;
    for (at, character) in line.char_indices() {
        match character {
            '"' => quoted = !quoted,
            ';' if !quoted => return &line[..at],
            _ => {}
        }
    }
    line
}

/// The characters of a rule's definition, being read.
struct Tokens {
    chars: Vec<char>,
    at: usize,
}

impl Tokens {
    fn blank(&mut self) {
        while self.chars.get(self.at).is_some_and(|c| c.is_whitespace()) {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.blank();
        self.chars.get(self.at).copied()
    }

    fn done(&mut self) -> bool {
        self.peek().is_none()
    }

    fn alternatives(&mut self) -> Abnf {
        let mut alternatives = vec![self.sequence()];
        while self.peek() == Some('/') {
            self.at += 1;
            alternatives.push(self.sequence());
        }
        if alternatives.len() == 1 {
            alternatives.remove(0)
        } else {
            Abnf::Alternatives(alternatives)
        }
    }

    fn sequence(&mut self) -> Abnf {
        let mut parts = Vec::new();
        while let Some(next) = self.peek()
            && !matches!(next, '/' | ')' | ']')
        {
            parts.push(self.repetition());
        }
        assert!(!parts.is_empty(), "an empty sequence at {}", self.at);
        if parts.len() == 1 {
            parts.remove(0)
        } else {
            Abnf::Sequence(parts)
        }
    }

    fn number(&mut self) -> Option<usize> {
        let start = self.at;
        while self.chars.get(self.at).is_some_and(char::is_ascii_digit) {
            self.at += 1;
        }
        (self.at > start).then(|| {
            self.chars[start..self.at]
                .iter()
                .collect::<String>()
                .parse()
                .unwrap_or_else(|error| panic!("a count: {}", atomos_error::said(&error)))
        })
    }

    fn repetition(&mut self) -> Abnf {
        self.blank();
        let least = self.number();
        let (least, most) = if self.chars.get(self.at) == Some(&'*') {
            self.at += 1;
            (least.unwrap_or(0), self.number())
        } else if let Some(exactly) = least {
            (exactly, Some(exactly))
        } else {
            return self.element();
        };
        Abnf::Repeated {
            least,
            most,
            inner: Box::new(self.element()),
        }
    }

    fn element(&mut self) -> Abnf {
        match self.peek() {
            Some('(') => {
                self.at += 1;
                let inner = self.alternatives();
                assert_eq!(self.peek(), Some(')'), "a group's end at {}", self.at);
                self.at += 1;
                inner
            }
            Some('[') => {
                self.at += 1;
                let inner = self.alternatives();
                assert_eq!(self.peek(), Some(']'), "an option's end at {}", self.at);
                self.at += 1;
                Abnf::Repeated {
                    least: 0,
                    most: Some(1),
                    inner: Box::new(inner),
                }
            }
            Some('"') => self.quoted(false),
            Some('%') => {
                self.at += 1;
                match self.chars.get(self.at) {
                    Some('s') => {
                        self.at += 1;
                        self.quoted(true)
                    }
                    Some('i') => {
                        self.at += 1;
                        self.quoted(false)
                    }
                    Some('x') => {
                        self.at += 1;
                        self.hexadecimal()
                    }
                    other => panic!("a numeric value of base {other:?}"),
                }
            }
            Some(_) => {
                let start = self.at;
                while self
                    .chars
                    .get(self.at)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '-')
                {
                    self.at += 1;
                }
                assert!(self.at > start, "an element at {start}");
                Abnf::Rule(
                    self.chars[start..self.at]
                        .iter()
                        .collect::<String>()
                        .to_lowercase(),
                )
            }
            None => panic!("an element at the end"),
        }
    }

    fn quoted(&mut self, sensitive: bool) -> Abnf {
        assert_eq!(self.chars.get(self.at), Some(&'"'));
        self.at += 1;
        let start = self.at;
        while self.chars.get(self.at).is_some_and(|c| *c != '"') {
            self.at += 1;
        }
        let text = self.chars[start..self.at].to_vec();
        self.at += 1;
        Abnf::Text { text, sensitive }
    }

    fn hex(&mut self) -> u32 {
        let start = self.at;
        while self.chars.get(self.at).is_some_and(char::is_ascii_hexdigit) {
            self.at += 1;
        }
        let digits: String = self.chars[start..self.at].iter().collect();
        u32::from_str_radix(&digits, 16)
            .unwrap_or_else(|error| panic!("{digits}: {}", atomos_error::said(&error)))
    }

    fn hexadecimal(&mut self) -> Abnf {
        let first = self.hex();
        match self.chars.get(self.at) {
            Some('-') => {
                self.at += 1;
                Abnf::Range(first, self.hex())
            }
            Some('.') => {
                let mut text = vec![first];
                while self.chars.get(self.at) == Some(&'.') {
                    self.at += 1;
                    text.push(self.hex());
                }
                Abnf::Text {
                    text: text.into_iter().filter_map(char::from_u32).collect(),
                    sensitive: true,
                }
            }
            _ => Abnf::Range(first, first),
        }
    }
}

// The texts' characters ------------------------------------------------------

/// The characters texts are made of, each with its General Category in the
/// Unicode Character Database 18.0.0 (`DerivedGeneralCategory.txt`):
/// every character I-Regexp's syntax gives a meaning to, and one at least
/// of most categories.
const SAMPLES: [(char, &str); 44] = [
    ('a', "Ll"),
    ('b', "Ll"),
    ('p', "Ll"),
    ('B', "Lu"),
    ('L', "Lu"),
    ('0', "Nd"),
    ('7', "Nd"),
    (' ', "Zs"),
    ('\n', "Cc"),
    ('\r', "Cc"),
    ('\t', "Cc"),
    ('-', "Pd"),
    ('^', "Sk"),
    ('$', "Sc"),
    ('.', "Po"),
    ('(', "Ps"),
    (')', "Pe"),
    ('[', "Ps"),
    (']', "Pe"),
    ('{', "Ps"),
    ('}', "Pe"),
    ('|', "Sm"),
    ('*', "Po"),
    ('+', "Sm"),
    ('?', "Po"),
    ('\\', "Po"),
    (',', "Po"),
    ('_', "Pc"),
    ('\u{2028}', "Zl"),
    ('\u{2029}', "Zp"),
    ('\u{300}', "Mn"),
    ('\u{903}', "Mc"),
    ('\u{20DD}', "Me"),
    ('\u{1C5}', "Lt"),
    ('\u{2B0}', "Lm"),
    ('\u{5D0}', "Lo"),
    ('\u{2160}', "Nl"),
    ('\u{B2}', "No"),
    ('\u{AB}', "Pi"),
    ('\u{BB}', "Pf"),
    ('\u{A9}', "So"),
    ('\u{AD}', "Cf"),
    ('\u{E000}', "Co"),
    ('\u{378}', "Cn"),
];

/// The General Category of a sample character.
fn sample_category(character: char) -> &'static str {
    SAMPLES
        .iter()
        .find(|(sample, _)| *sample == character)
        .map_or_else(
            || panic!("{character:?} is no sample"),
            |(_, category)| category,
        )
}

// The generator ---------------------------------------------------------------

/// `SplitMix64` (Steele, Lea and Flood, 2014): the generator's choices, from
/// a seed proptest draws.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }
}

/// How few rule expansions each expression needs at the least, so that the
/// generator ends: a rule one more than its definition.
fn heights(grammar: &Grammar) -> BTreeMap<String, usize> {
    let mut heights: BTreeMap<String, usize> = grammar
        .keys()
        .map(|name| (name.clone(), usize::MAX))
        .collect();
    for _ in 0..grammar.len() {
        for (name, definition) in grammar {
            let height = height(definition, &heights);
            heights.insert(name.clone(), height);
        }
    }
    heights
}

fn height(expression: &Abnf, heights: &BTreeMap<String, usize>) -> usize {
    match expression {
        Abnf::Alternatives(alternatives) => alternatives
            .iter()
            .map(|alternative| height(alternative, heights))
            .min()
            .unwrap_or(0),
        Abnf::Sequence(parts) => parts
            .iter()
            .map(|part| height(part, heights))
            .max()
            .unwrap_or(0),
        Abnf::Repeated { least: 0, .. } | Abnf::Text { .. } | Abnf::Range(..) => 0,
        Abnf::Repeated { inner, .. } => height(inner, heights),
        Abnf::Rule(name) => heights
            .get(name)
            .copied()
            .unwrap_or(usize::MAX)
            .saturating_add(1),
    }
}

/// A text of the grammar, drawn at random.
struct Generator<'g> {
    grammar: &'g Grammar,
    heights: BTreeMap<String, usize>,
    random: Random,
}

impl Generator<'_> {
    /// A text `rule` derives, its expansions nested at most `budget` deep.
    fn text(&mut self, rule: &str, budget: usize) -> String {
        let mut text = String::new();
        self.expand(&Abnf::Rule(rule.to_owned()), budget, &mut text);
        text
    }

    fn expand(&mut self, expression: &Abnf, budget: usize, text: &mut String) {
        match expression {
            Abnf::Alternatives(alternatives) => {
                let fitting: Vec<&Abnf> = alternatives
                    .iter()
                    .filter(|alternative| height(alternative, &self.heights) <= budget)
                    .collect();
                let chosen = if fitting.is_empty() {
                    alternatives
                        .iter()
                        .min_by_key(|alternative| height(alternative, &self.heights))
                        .unwrap_or_else(|| panic!("no alternative"))
                } else {
                    fitting[self.random.below(fitting.len())]
                };
                self.expand(chosen, budget, text);
            }
            Abnf::Sequence(parts) => {
                for part in parts {
                    self.expand(part, budget, text);
                }
            }
            Abnf::Repeated { least, most, inner } => {
                let room = if height(inner, &self.heights) <= budget {
                    3
                } else {
                    0
                };
                let most = most.unwrap_or(least + room).min(least + room);
                let count = least + self.random.below(most - least + 1);
                for _ in 0..count {
                    self.expand(inner, budget, text);
                }
            }
            Abnf::Rule(name) => {
                let definition = &self.grammar[name.as_str()];
                self.expand(definition, budget.saturating_sub(1), text);
            }
            Abnf::Text {
                text: characters,
                sensitive,
            } => {
                for character in characters {
                    if !sensitive && self.random.below(2) == 0 {
                        text.push(character.to_ascii_uppercase());
                    } else {
                        text.push(*character);
                    }
                }
            }
            Abnf::Range(first, last) => {
                let inside: Vec<char> = SAMPLES
                    .iter()
                    .map(|(sample, _)| *sample)
                    .filter(|sample| (*first..=*last).contains(&u32::from(*sample)))
                    .collect();
                let character = if !inside.is_empty() && self.random.below(4) != 0 {
                    inside[self.random.below(inside.len())]
                } else {
                    let span = usize::try_from(last - first).unwrap_or(0) + 1;
                    let code = *first + u32::try_from(self.random.below(span)).unwrap_or(0);
                    char::from_u32(code).unwrap_or('a')
                };
                text.push(character);
            }
        }
    }
}

// The recogniser --------------------------------------------------------------

/// A rule's derivation of a part of a text: where it starts and ends, and
/// the derivations of the rules inside it.
#[derive(Debug, Clone)]
struct Derivation {
    rule: String,
    start: usize,
    end: usize,
    children: Vec<Derivation>,
}

/// Each place a parse can end at, once, with the first derivation that
/// ends there, in the order of preference: alternatives as written,
/// options and repetitions taken as often as they can be.
type Parses = Vec<(usize, Vec<Derivation>)>;

/// A recogniser of a grammar's texts, by backtracking over every parse of
/// each rule at each place, remembered.
struct Recogniser<'g> {
    grammar: &'g Grammar,
    text: Vec<char>,
    memo: Memo,
}

/// The parses of each rule at each place, as far as they are known.
type Memo = HashMap<(String, usize), Rc<Vec<(usize, Derivation)>>>;

impl Recogniser<'_> {
    /// The derivation of the whole text from `rule`, where there is one.
    fn derivation(&mut self, rule: &str) -> Option<Derivation> {
        let length = self.text.len();
        self.rule(rule, 0)
            .iter()
            .find(|(end, _)| *end == length)
            .map(|(_, derivation)| derivation.clone())
    }

    fn rule(&mut self, name: &str, start: usize) -> Rc<Vec<(usize, Derivation)>> {
        let key = (name.to_owned(), start);
        if let Some(known) = self.memo.get(&key) {
            return Rc::clone(known);
        }
        let grammar = self.grammar;
        let definition = &grammar[name];
        let parses: Vec<(usize, Derivation)> = self
            .parses(definition, start)
            .into_iter()
            .map(|(end, children)| {
                (
                    end,
                    Derivation {
                        rule: name.to_owned(),
                        start,
                        end,
                        children,
                    },
                )
            })
            .collect();
        let parses = Rc::new(parses);
        self.memo.insert(key, Rc::clone(&parses));
        parses
    }

    fn parses(&mut self, expression: &Abnf, start: usize) -> Parses {
        match expression {
            Abnf::Alternatives(alternatives) => {
                let mut parses = Vec::new();
                for alternative in alternatives {
                    for parse in self.parses(alternative, start) {
                        add(&mut parses, parse);
                    }
                }
                parses
            }
            Abnf::Sequence(parts) => {
                let mut states: Parses = vec![(start, Vec::new())];
                for part in parts {
                    let mut next = Vec::new();
                    for (at, children) in states {
                        for (end, more) in self.parses(part, at) {
                            let mut joined = children.clone();
                            joined.extend(more);
                            add(&mut next, (end, joined));
                        }
                    }
                    states = next;
                }
                states
            }
            Abnf::Repeated { least, most, inner } => {
                let mut rounds: Vec<Parses> = vec![vec![(start, Vec::new())]];
                let mut seen: BTreeSet<usize> = BTreeSet::from([start]);
                while most.is_none_or(|most| rounds.len() <= most) {
                    let mut next = Vec::new();
                    for (at, children) in rounds.last().into_iter().flatten() {
                        for (end, more) in self.parses(inner, *at) {
                            let mut joined = children.clone();
                            joined.extend(more);
                            add(&mut next, (end, joined));
                        }
                    }
                    let progress = next.iter().any(|(end, _)| !seen.contains(end));
                    seen.extend(next.iter().map(|(end, _)| *end));
                    if next.is_empty() || (most.is_none() && !progress && rounds.len() > *least) {
                        break;
                    }
                    rounds.push(next);
                }
                let mut parses = Vec::new();
                for round in rounds.into_iter().skip(*least).rev() {
                    for parse in round {
                        add(&mut parses, parse);
                    }
                }
                parses
            }
            Abnf::Rule(name) => self
                .rule(name, start)
                .iter()
                .map(|(end, derivation)| (*end, vec![derivation.clone()]))
                .collect(),
            Abnf::Text { text, sensitive } => {
                let end = start + text.len();
                let matches = self.text.get(start..end).is_some_and(|found| {
                    found.iter().zip(text).all(|(found, wanted)| {
                        found == wanted || (!sensitive && found.eq_ignore_ascii_case(wanted))
                    })
                });
                if matches {
                    vec![(end, Vec::new())]
                } else {
                    Vec::new()
                }
            }
            Abnf::Range(first, last) => match self.text.get(start) {
                Some(found) if (*first..=*last).contains(&u32::from(*found)) => {
                    vec![(start + 1, Vec::new())]
                }
                _ => Vec::new(),
            },
        }
    }
}

/// `parse` added to `parses`, unless a parse there ends at the same place.
fn add(parses: &mut Parses, parse: (usize, Vec<Derivation>)) {
    if !parses.iter().any(|(end, _)| *end == parse.0) {
        parses.push(parse);
    }
}

// The model: what a derivation means ----------------------------------------

/// A member of a class.
#[derive(Debug, Clone)]
enum Member {
    Range(char, char),
    Property { name: String, negated: bool },
}

/// What a regexp means, as its derivation says, in XML Schema's terms.
#[derive(Debug, Clone)]
enum Model {
    Character(char),
    Class {
        negated: bool,
        members: Vec<Member>,
    },
    Sequence(Vec<Model>),
    Choice(Vec<Model>),
    Repeat {
        inner: Box<Model>,
        least: u64,
        most: Option<u64>,
    },
}

/// What a derivation holds that a restriction beyond the grammar refuses.
#[derive(Debug, Default)]
struct Defects {
    /// A range downwards (XML Schema Part 2, appendix F).
    downwards: bool,
    /// A quantifier whose least count is larger than its most (XML Schema
    /// Part 2, appendix F).
    least_above_most: bool,
    /// The class `[^]` (RFC 9485, section 3).
    empty_negation: bool,
}

/// The first derivation of `rule` among those inside `derivation`.
fn child<'d>(derivation: &'d Derivation, rule: &str) -> Option<&'d Derivation> {
    derivation.children.iter().find(|child| child.rule == rule)
}

/// The meaning of a derivation of the text `text`.
struct Meaning<'t> {
    text: &'t [char],
    defects: Defects,
}

impl Meaning<'_> {
    fn text_of(&self, derivation: &Derivation) -> String {
        self.text[derivation.start..derivation.end].iter().collect()
    }

    fn regexp(&mut self, derivation: &Derivation) -> Model {
        assert_eq!(derivation.rule, "i-regexp");
        Model::Choice(
            derivation
                .children
                .iter()
                .map(|branch| {
                    Model::Sequence(
                        branch
                            .children
                            .iter()
                            .map(|piece| self.piece(piece))
                            .collect(),
                    )
                })
                .collect(),
        )
    }

    fn piece(&mut self, piece: &Derivation) -> Model {
        let atom = child(piece, "atom").unwrap_or_else(|| panic!("a piece without its atom"));
        let model = self.atom(atom);
        let Some(quantifier) = child(piece, "quantifier") else {
            return model;
        };
        let (least, most) = match self.text_of(quantifier).as_str() {
            "*" => (0, None),
            "+" => (1, None),
            "?" => (0, Some(1)),
            written => {
                let counts: Vec<u64> = written
                    .trim_matches(|c| c == '{' || c == '}')
                    .split(',')
                    .map(|count| {
                        count
                            .parse()
                            .unwrap_or(if count.is_empty() { 0 } else { u64::MAX })
                    })
                    .collect();
                let least = counts[0];
                let most = if written.contains(',') {
                    counts.get(1).copied().filter(|_| !written.ends_with(",}"))
                } else {
                    Some(least)
                };
                if most.is_some_and(|most| least > most) {
                    self.defects.least_above_most = true;
                }
                (least, most)
            }
        };
        Model::Repeat {
            inner: Box::new(model),
            least,
            most,
        }
    }

    fn atom(&mut self, atom: &Derivation) -> Model {
        if let Some(normal) = child(atom, "normalchar") {
            return Model::Character(self.text[normal.start]);
        }
        if let Some(class) = child(atom, "charclass") {
            return self.class(class);
        }
        let inner = child(atom, "i-regexp").unwrap_or_else(|| panic!("an atom of nothing"));
        self.regexp(inner)
    }

    fn class(&mut self, class: &Derivation) -> Model {
        if let Some(escape) = child(class, "singlecharesc") {
            return Model::Character(self.escaped(escape));
        }
        if let Some(escape) = child(class, "charclassesc") {
            return Model::Class {
                negated: false,
                members: vec![self.property(escape)],
            };
        }
        if let Some(expression) = child(class, "charclassexpr") {
            return self.class_expression(expression);
        }
        Model::Class {
            negated: true,
            members: vec![Member::Range('\n', '\n'), Member::Range('\r', '\r')],
        }
    }

    fn escaped(&self, escape: &Derivation) -> char {
        match self.text[escape.start + 1] {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            other => other,
        }
    }

    fn property(&self, escape: &Derivation) -> Member {
        let written = self.text_of(escape);
        Member::Property {
            name: written[3..written.len() - 1].to_owned(),
            negated: written.starts_with("\\P"),
        }
    }

    fn class_character(&self, character: &Derivation) -> char {
        match child(character, "singlecharesc") {
            Some(escape) => self.escaped(escape),
            None => self.text[character.start],
        }
    }

    fn class_expression(&mut self, expression: &Derivation) -> Model {
        let elements: Vec<&Derivation> = expression
            .children
            .iter()
            .filter(|child| child.rule == "cce1")
            .collect();
        let first_at = elements
            .first()
            .map_or(expression.end - 1, |first| first.start);
        let negated = self.text[expression.start + 1] == '^' && first_at != expression.start + 1;
        if self.text_of(expression) == "[^]" {
            self.defects.empty_negation = true;
        }
        let mut members = Vec::new();
        let opening = expression.start + 1 + usize::from(negated);
        if first_at > opening {
            members.push(Member::Range('-', '-'));
        }
        let last_end = elements.last().map_or(opening + 1, |last| last.end);
        if last_end < expression.end - 1 {
            members.push(Member::Range('-', '-'));
        }
        for element in elements {
            if let Some(escape) = child(element, "charclassesc") {
                members.push(self.property(escape));
                continue;
            }
            let characters: Vec<char> = element
                .children
                .iter()
                .filter(|child| child.rule == "ccchar")
                .map(|character| self.class_character(character))
                .collect();
            match characters.as_slice() {
                [only] => members.push(Member::Range(*only, *only)),
                [first, last] => {
                    if first > last {
                        self.defects.downwards = true;
                    }
                    members.push(Member::Range(*first, *last));
                }
                other => panic!("a class element of {other:?}"),
            }
        }
        Model::Class { negated, members }
    }
}

/// The instructions a regexp's program holds, as `LARGEST_PROGRAM`'s
/// documentation counts them: one a character or a class, two a further
/// branch, each copy of a repetition one at least, a copy that may be left
/// out one more, and a repetition without bound two more.
fn size(model: &Model) -> u64 {
    match model {
        Model::Character(_) | Model::Class { .. } => 1,
        Model::Sequence(parts) => parts.iter().map(size).fold(0, u64::saturating_add),
        Model::Choice(branches) => branches
            .iter()
            .map(size)
            .fold(0, u64::saturating_add)
            .saturating_add(2 * (branches.len() as u64 - 1)),
        Model::Repeat { inner, least, most } => {
            let inner = size(inner);
            let required = inner.max(1).saturating_mul(*least);
            let optional = match most {
                None => inner.saturating_add(2),
                Some(most) => most
                    .saturating_sub(*least)
                    .saturating_mul(inner.saturating_add(1)),
            };
            required.saturating_add(optional)
        }
    }
}

/// The most instructions `model` or any part of it holds: what the
/// reader bounds, a part refused though a `{0}` around it would write
/// none of it.
fn largest(model: &Model) -> u64 {
    let parts = match model {
        Model::Character(_) | Model::Class { .. } => 0,
        Model::Sequence(parts) | Model::Choice(parts) => {
            parts.iter().map(largest).max().unwrap_or(0)
        }
        Model::Repeat { inner, .. } => largest(inner),
    };
    size(model).max(parts)
}

/// Whether `character` is a member of `member`.
fn holds(member: &Member, character: char) -> bool {
    match member {
        Member::Range(first, last) => (*first..=*last).contains(&character),
        Member::Property { name, negated } => {
            let category = sample_category(character);
            (category == name || (name.len() == 1 && category.starts_with(name.as_str())))
                != *negated
        }
    }
}

/// Every place a match of `model` from `start` in `text` can end at.
fn ends(model: &Model, text: &[char], start: usize) -> BTreeSet<usize> {
    match model {
        Model::Character(character) => {
            if text.get(start) == Some(character) {
                BTreeSet::from([start + 1])
            } else {
                BTreeSet::new()
            }
        }
        Model::Class { negated, members } => match text.get(start) {
            Some(found) if members.iter().any(|member| holds(member, *found)) != *negated => {
                BTreeSet::from([start + 1])
            }
            _ => BTreeSet::new(),
        },
        Model::Sequence(parts) => {
            let mut places = BTreeSet::from([start]);
            for part in parts {
                places = places
                    .iter()
                    .flat_map(|place| ends(part, text, *place))
                    .collect();
            }
            places
        }
        Model::Choice(branches) => branches
            .iter()
            .flat_map(|branch| ends(branch, text, start))
            .collect(),
        Model::Repeat { inner, least, most } => {
            let mut places = BTreeSet::from([start]);
            let mut ended = BTreeSet::new();
            let mut taken: u64 = 0;
            loop {
                if taken >= *least {
                    let before = ended.len();
                    ended.extend(places.iter().copied());
                    if most.is_none() && ended.len() == before && taken > *least {
                        break;
                    }
                }
                if most.is_some_and(|most| taken >= most) || places.is_empty() {
                    break;
                }
                places = places
                    .iter()
                    .flat_map(|place| ends(inner, text, *place))
                    .collect();
                taken += 1;
            }
            ended
        }
    }
}

/// The model's `match`: whether the whole text matches.
fn model_matches(model: &Model, text: &[char]) -> bool {
    ends(model, text, 0).contains(&text.len())
}

/// The model's `search`: whether a part of the text matches.
fn model_searches(model: &Model, text: &[char]) -> bool {
    (0..=text.len()).any(|start| !ends(model, text, start).is_empty())
}

/// The grammar, read once a test.
fn rfc_9485() -> Grammar {
    grammar(GRAMMAR)
}

/// What a text is to the grammar and its restrictions: no regexp, a regexp
/// with what refuses it, or a regexp and its meaning.
enum Verdict {
    NotDerived,
    Restricted(Vec<&'static str>),
    Meant(Model),
}

/// The refusals' expectations, of each restriction beyond the grammar.
const DOWNWARDS: &str = "a range whose first character is no later than its last";
const LEAST_ABOVE_MOST: &str = "a quantifier whose least count is no larger than its most";
const EMPTY_NEGATION: &str = "a class of one character at least, which [^] is not";
const TOO_LARGE: &str =
    "a regexp whose program, and each part of it, holds at most 10000 instructions";

/// What `text` is to the grammar.
fn verdict(grammar: &Grammar, text: &str) -> Verdict {
    let characters: Vec<char> = text.chars().collect();
    let mut recogniser = Recogniser {
        grammar,
        text: characters.clone(),
        memo: HashMap::new(),
    };
    let Some(derivation) = recogniser.derivation("i-regexp") else {
        return Verdict::NotDerived;
    };
    let mut meaning = Meaning {
        text: &characters,
        defects: Defects::default(),
    };
    let model = meaning.regexp(&derivation);
    let mut refusals = Vec::new();
    if meaning.defects.downwards {
        refusals.push(DOWNWARDS);
    }
    if meaning.defects.least_above_most {
        refusals.push(LEAST_ABOVE_MOST);
    }
    if meaning.defects.empty_negation {
        refusals.push(EMPTY_NEGATION);
    }
    if largest(&model) > LARGEST_PROGRAM as u64 {
        refusals.push(TOO_LARGE);
    }
    if refusals.is_empty() {
        Verdict::Meant(model)
    } else {
        Verdict::Restricted(refusals)
    }
}

/// The reader held to the verdict on `text`: refused where the grammar
/// does not derive it, refused for one of its restrictions where it has
/// any, read otherwise; and the meaning, where it is read.
fn held_to_the_grammar(grammar: &Grammar, text: &str) -> Result<Option<(Regexp, Model)>, String> {
    let read = Regexp::read(text);
    match (verdict(grammar, text), read) {
        (Verdict::NotDerived, Err(_)) => Ok(None),
        (Verdict::NotDerived, Ok(_)) => Err(format!("{text:?} is no I-Regexp, and was read")),
        (Verdict::Restricted(refusals), Err(error)) if refusals.contains(&error.expected()) => {
            Ok(None)
        }
        (Verdict::Restricted(refusals), Err(error)) => Err(format!(
            "{text:?} is restricted by {refusals:?}, and was refused: {}",
            atomos_error::said(&error)
        )),
        (Verdict::Restricted(refusals), Ok(_)) => Err(format!(
            "{text:?} is restricted by {refusals:?}, and was read"
        )),
        (Verdict::Meant(model), Ok(regexp)) => Ok(Some((regexp, model))),
        (Verdict::Meant(_), Err(error)) => Err(format!(
            "{text:?} is an I-Regexp, and was refused: {}",
            atomos_error::said(&error)
        )),
    }
}

/// The characters a mutation puts into a text: those of the syntax, the
/// letters of the escapes and the categories, digits.
const MUTATIONS: &str = "()[]{}\\|*+?-^,.pPLulnrt019a ";

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property, oracle RFC 9485's grammar and its restrictions: a regexp
    /// the grammar derives, drawn at random from the RFC's own ABNF, is
    /// read -- unless a range runs downwards, a quantifier's least count
    /// is above its most, it is `[^]`, or its program or a part of it would
    /// be larger than `LARGEST_PROGRAM`, each of which is refused for that.
    #[test]
    fn a_regexp_the_grammar_derives_is_read_unless_a_restriction_refuses_it(seed in any::<u64>()) {
        let grammar = rfc_9485();
        let mut generator = Generator {
            grammar: &grammar,
            heights: heights(&grammar),
            random: Random(seed),
        };
        let text = generator.text("i-regexp", 12);
        prop_assert!(
            !matches!(verdict(&grammar, &text), Verdict::NotDerived),
            "the recogniser refuses the generator's {:?}", text
        );
        let held = held_to_the_grammar(&grammar, &text);
        prop_assert!(held.is_ok(), "{}", held.err().unwrap_or_default());
    }

    /// Property, oracle RFC 9485's grammar: a regexp mutated -- characters
    /// of the syntax put in, taken out or put in the place of others -- is
    /// refused exactly where the grammar refuses it (or a restriction
    /// beyond it does), and read otherwise.
    #[test]
    fn a_mutated_regexp_is_refused_exactly_where_the_grammar_refuses_it(
        seed in any::<u64>(),
        edits in prop::collection::vec((0..3_u8, any::<u16>(), 0..MUTATIONS.len()), 1..4),
    ) {
        let grammar = rfc_9485();
        let mut generator = Generator {
            grammar: &grammar,
            heights: heights(&grammar),
            random: Random(seed),
        };
        let mut text: Vec<char> = generator.text("i-regexp", 12).chars().collect();
        for (kind, place, character) in edits {
            let character = MUTATIONS.chars().nth(character).unwrap_or('a');
            let place = usize::from(place) % (text.len() + 1);
            match kind {
                0 => text.insert(place, character),
                1 if place < text.len() => {
                    text.remove(place);
                }
                _ if place < text.len() => text[place] = character,
                _ => text.push(character),
            }
        }
        let text: String = text.into_iter().collect();
        let held = held_to_the_grammar(&grammar, &text);
        prop_assert!(held.is_ok(), "{}", held.err().unwrap_or_default());
    }

    /// Differential, oracle the language the grammar's derivation of the
    /// regexp means (XML Schema Part 2, appendix F), matched by the set of
    /// places each part can end at: `is_match` says whether the whole of a
    /// text is in it, `search` whether a part is, over texts of characters
    /// of every kind the syntax gives a meaning to.
    #[test]
    fn a_regexp_matches_what_its_derivation_means(
        seed in any::<u64>(),
        texts in prop::collection::vec(prop::collection::vec(0..SAMPLES.len(), 0..7), 8),
    ) {
        let grammar = rfc_9485();
        let mut generator = Generator {
            grammar: &grammar,
            heights: heights(&grammar),
            random: Random(seed),
        };
        let text = generator.text("i-regexp", 12);
        let held = held_to_the_grammar(&grammar, &text);
        prop_assert!(held.is_ok(), "{}", held.as_ref().err().cloned().unwrap_or_default());
        if let Ok(Some((regexp, model))) = held {
            for indexes in texts {
                let characters: Vec<char> = indexes.iter().map(|index| SAMPLES[*index].0).collect();
                let subject: String = characters.iter().collect();
                prop_assert_eq!(
                    regexp.is_match(&subject),
                    model_matches(&model, &characters),
                    "match({:?}, {:?})", subject, text
                );
                prop_assert_eq!(
                    regexp.search(&subject),
                    model_searches(&model, &characters),
                    "search({:?}, {:?})", subject, text
                );
                prop_assert!(!regexp.is_match(&subject) || regexp.search(&subject));
            }
        }
    }
}

// The RFCs' own examples, and the refusals --------------------------------

/// The regexp `text`, read, or the test failed with its refusal.
fn regexp(text: &str) -> Regexp {
    Regexp::read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// Specification example, RFC 9485 section 5.1's Table 1 and section 8:
/// the substitutes for `\S` and `\d`, and a range quantifier.
#[test]
fn the_rfc_9485_examples_match_as_the_rfc_says() {
    let not_space = regexp("[^ \\t\\n\\r]");
    assert!(not_space.is_match("x"));
    assert!(!not_space.is_match(" "));
    assert!(!not_space.is_match("\t"));
    let digit = regexp("[0-9]");
    assert!(digit.is_match("7"));
    assert!(!digit.is_match("\u{660}"), "Arabic-Indic zero is no [0-9]");
    let counted = regexp("a{2,4}");
    assert!(!counted.is_match("a"));
    assert!(counted.is_match("aa"));
    assert!(counted.is_match("aaaa"));
    assert!(!counted.is_match("aaaaa"));
    assert!(regexp("(a{2,4}){2,4}").is_match("aaaaa"));
}

/// Specification example, RFC 9535 sections 2.4.6 and 2.4.7: `match` on a
/// date and `search` on a name, in a filter.
#[test]
fn the_rfc_9535_function_examples_select_as_the_rfc_says() {
    let document = json!([
        {"date": "1974-05-01", "author": "Bob"},
        {"date": "1974-06-01", "author": "Rob Pike"},
        {"date": "1974-05-1", "author": "Alice"},
    ]);
    assert_eq!(
        common::paths("$[?match(@.date, \"1974-05-..\")]", &document),
        ["$[0]"]
    );
    assert_eq!(
        common::paths("$[?search(@.author, \"[BR]ob\")]", &document),
        ["$[0]", "$[1]"]
    );
}

/// Equivalence partition of what `.` and the escapes stand for (RFC 9485,
/// section 5.3; XML Schema Part 2, appendix F): `.` is any character but a
/// line feed and a carriage return; `^` and `$` are characters; `\p` and
/// `\P` name a category or a major class.
#[test]
fn the_dot_and_the_escapes_hold_what_xml_schema_says() {
    let dot = regexp(".");
    assert!(dot.is_match("\u{2028}"));
    assert!(dot.is_match("\u{1F600}"));
    assert!(!dot.is_match("\n"));
    assert!(!dot.is_match("\r"));
    assert!(regexp("^a$").is_match("^a$"));
    assert!(!regexp("^a$").is_match("a"));
    assert!(regexp("\\p{Lu}").is_match("B"));
    assert!(!regexp("\\p{Lu}").is_match("b"));
    assert!(regexp("\\P{L}").is_match("1"));
    assert!(regexp("[\\p{Nd}a-c]+").is_match("1b\u{660}"));
    assert!(regexp("[^\\P{Ll}]").is_match("q"));
    assert!(regexp("\\p{Cn}").is_match("\u{378}"));
    assert!(regexp("\\n\\r\\t\\.").is_match("\n\r\t."));
    assert!(regexp("()").is_match(""));
    assert!(regexp("a|").is_match(""));
    assert!(regexp("a{0}").is_match(""));
    assert!(regexp("(ab)+").search("xabababx"));
}

/// Equivalence partition of the refusals, one of each: where, what was
/// expected, and what was found, against the grammar and the restrictions
/// the reader documents.
#[test]
fn a_regexp_is_refused_where_it_stops_being_one_with_what_was_expected() {
    for (text, said) in REFUSALS.iter().copied() {
        match Regexp::read(text) {
            Ok(_) => panic!("{text} was read"),
            Err(error) => assert_eq!(error.to_string(), said, "{text}"),
        }
    }
}

/// Each refusal of a regexp, and what it says.
const REFUSALS: &[(&str, &str)] = &[
    (
        "a)",
        "at character 2: expected '|' or the end of the regexp, a ')' without its '(', found ')'",
    ),
    (
        "(a",
        "at character 3: expected ')' to close the group, found the end of the text",
    ),
    (
        "*",
        "at character 1: expected a character, '.', an escape, a class in brackets, or a group, before any quantifier, found '*'",
    ),
    (
        "a**",
        "at character 3: expected a character, '.', an escape, a class in brackets, or a group, before any quantifier, found '*'",
    ),
    (
        "a{",
        "at character 3: expected a digit of the quantifier's count, found the end of the text",
    ),
    (
        "a{2",
        "at character 4: expected '}' to close the quantifier, found the end of the text",
    ),
    (
        "a{2,x}",
        "at character 5: expected '}' to close the quantifier, found 'x'",
    ),
    (
        "a{3,2}",
        "at character 2: expected a quantifier whose least count is no larger than its most, found a larger least count",
    ),
    (
        "\\d",
        "at character 2: expected an escape: \\n, \\r, \\t, \\p{..}, \\P{..}, or a backslash before one of ( ) * + - . ? [ \\ ] ^ { | }, found 'd'",
    ),
    (
        "\\p",
        "at character 3: expected '{' and a General Category, found the end of the text",
    ),
    (
        "\\p{X}",
        "at character 4: expected a General Category: L, M, N, P, Z, S or C, and its second letter, found 'X'",
    ),
    (
        "\\p{Lx}",
        "at character 5: expected '}' or a second letter of L: l, m, o, t or u, found 'x'",
    ),
    (
        "\\p{Mx}",
        "at character 5: expected '}' or a second letter of M: c, e or n, found 'x'",
    ),
    (
        "\\p{Nx}",
        "at character 5: expected '}' or a second letter of N: d, l or o, found 'x'",
    ),
    (
        "\\p{Px}",
        "at character 5: expected '}' or a second letter of P: c, d, e, f, i, o or s, found 'x'",
    ),
    (
        "\\p{Zx}",
        "at character 5: expected '}' or a second letter of Z: l, p or s, found 'x'",
    ),
    (
        "\\p{Sx}",
        "at character 5: expected '}' or a second letter of S: c, k, m or o, found 'x'",
    ),
    (
        "\\p{Cs}",
        "at character 5: expected '}' or a second letter of C: c, f, n or o, found 's'",
    ),
    (
        "\\p{L",
        "at character 5: expected '}' after the General Category, found the end of the text",
    ),
    (
        "[^]",
        "at character 3: expected a class of one character at least, which [^] is not, found ']'",
    ),
    (
        "[]",
        "at character 2: expected a character of a class, with '-', '[', ']' and '\\' escaped, or a category, found ']'",
    ),
    (
        "[a",
        "at character 3: expected a character of a class, with '-', '[', ']' and '\\' escaped, or a category, found the end of the text",
    ),
    (
        "[a-]b]",
        "at character 6: expected a character, '.', an escape, a class in brackets, or a group, before any quantifier, found ']'",
    ),
    (
        "[a--]",
        "at character 4: expected a character of a class, with '-', '[', ']' and '\\' escaped, or a category, found '-'",
    ),
    (
        "[--a]",
        "at character 4: expected ']' after a '-' that ends a class, found 'a'",
    ),
    (
        "[z-a]",
        "at character 2: expected a range whose first character is no later than its last, found a range downwards",
    ),
    (
        "[a-\\p{L}]",
        "at character 5: expected an escape: \\n, \\r, \\t, \\p{..}, \\P{..}, or a backslash before one of ( ) * + - . ? [ \\ ] ^ { | }, found 'p'",
    ),
    (
        "a{10001}",
        "at character 2: expected a regexp whose program, and each part of it, holds at most 10000 instructions, found what makes it larger",
    ),
    (
        "(a{1000}){1000}",
        "at character 10: expected a regexp whose program, and each part of it, holds at most 10000 instructions, found what makes it larger",
    ),
    (
        "a{1000}{1000}",
        "at character 8: expected a character, '.', an escape, a class in brackets, or a group, before any quantifier, found '{'",
    ),
];

/// Boundary value of [`LARGEST_PROGRAM`]: a program of exactly as many
/// instructions is read, one more is refused, whether the instructions
/// come of a count, of branches or of characters one after another.
#[test]
fn a_program_of_the_largest_size_is_read_and_one_larger_refused() {
    assert!(Regexp::read("a{10000}").is_ok());
    assert!(Regexp::read("a{10001}").is_err());
    assert!(Regexp::read(&"a".repeat(LARGEST_PROGRAM)).is_ok());
    let longer = Regexp::read(&"a".repeat(LARGEST_PROGRAM + 1));
    assert_eq!(longer.map(|_| ()).map_err(|error| error.at()), Err(10_001));
    // 3334 branches of one character: 3334 + 2 * 3333 = 10000.
    let branches = vec!["a"; 3334].join("|");
    assert!(Regexp::read(&branches).is_ok());
    let more = vec!["a"; 3335].join("|");
    assert!(Regexp::read(&more).is_err());
    assert!(
        Regexp::read("a{0,4999}").is_ok(),
        "4999 optional copies, 2 each"
    );
    assert!(Regexp::read("a{0,5000}").is_ok());
    assert!(Regexp::read("a{0,5001}").is_err());
    assert!(Regexp::read("(){10000}").is_ok());
    assert!(Regexp::read("(){10001}").is_err());
    assert!(Regexp::read("a{99999999999999999999}").is_err());
}

/// Boundary value of [`MOST_DEPTH`] for groups: groups nested as deep as
/// it says are read, one deeper refused where the deeper group opens.
#[test]
fn groups_nested_to_the_most_depth_are_read_and_one_deeper_refused() {
    let nested = |depth: usize| format!("{}a{}", "(".repeat(depth), ")".repeat(depth));
    assert!(regexp(&nested(MOST_DEPTH)).is_match("a"));
    match Regexp::read(&nested(MOST_DEPTH + 1)) {
        Ok(_) => panic!("a group too deep was read"),
        Err(error) => assert_eq!(
            error.to_string(),
            format!(
                "at character {}: expected a regexp whose groups nest at most 64 deep, found a group deeper",
                MOST_DEPTH + 1
            )
        ),
    }
}

/// Property, oracle the bound of RFC 9485 section 8 on linear time: over
/// a text of n characters, patterns that make a backtracking matcher take
/// exponential time -- nested and alternated repetitions that fail at the
/// end -- take no more work than (n + 1) times their program, counted by
/// the select's bound, and the work grows with n and no faster.
#[test]
fn a_pathological_regexp_takes_work_linear_in_the_text() {
    for pattern in [
        "(a|a)*b",
        "(a*)*b",
        "(a+)+b",
        "(a|aa)*c",
        "(.*a){12}x",
        "(a?){30}a{30}b",
    ] {
        for length in [1_000_usize, 10_000, 100_000] {
            let document = json!(["a".repeat(length)]);
            let query = common::query(&format!("$[?match(@, '{pattern}')]"));
            // Each character's step follows at most each instruction once;
            // the patterns' programs are below 200 instructions.
            let linear = 200 * (length as u64 + 1) + 100;
            let nodes = query
                .select_within(&document, linear)
                .unwrap_or_else(|error| {
                    panic!("{pattern} over {length}: {}", atomos_error::said(&error))
                });
            assert!(nodes.is_empty(), "{pattern} matched {length} a's");
        }
    }
}

/// Equivalence partition of `match` and `search` in a filter (RFC 9535,
/// sections 2.4.6 and 2.4.7): an I-Regexp the document holds is read as
/// the query is evaluated; one that is no I-Regexp, a text or a regexp
/// that is no string, gives false, never an error.
#[test]
fn a_regexp_the_document_holds_is_read_as_the_query_is_evaluated() {
    let document = json!({
        "values": ["ab", "b", 1],
        "good": "a.",
        "bad": "a(",
        "number": 1,
    });
    assert_eq!(
        common::paths("$.values[?match(@, $.good)]", &document),
        ["$['values'][0]"]
    );
    assert_eq!(
        common::paths("$.values[?search(@, $.good)]", &document),
        ["$['values'][0]"]
    );
    assert_eq!(
        common::paths("$.values[?match(@, $.bad)]", &document),
        common::NONE
    );
    assert_eq!(
        common::paths("$.values[?match(@, $.number)]", &document),
        common::NONE
    );
    assert_eq!(
        common::paths("$.values[?match(@, $.missing)]", &document),
        common::NONE
    );
    assert_eq!(
        common::paths("$.values[?match(@, 'a(')]", &document),
        common::NONE
    );
    assert_eq!(
        common::paths("$.values[?match(@, true)]", &document),
        common::NONE
    );
    let query = Query::read("$[?search(@, $.pattern)]").map_err(|error| atomos_error::said(&error));
    assert!(query.is_ok());
}

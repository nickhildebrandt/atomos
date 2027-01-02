// SPDX-License-Identifier: Apache-2.0

//! [`read`]: the ruleset's text made data, the subset of nftables' language
//! the `firewall` module writes, and a refusal at its line for anything
//! else.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::tokens::{Kind, Token, Untokenised, cut};
use super::{
    AddressKind, Base, Chain, ChainKind, Comparison, Field, Hook, Include, Interval, Key, Limit,
    Match, Meter, Policy, Rule, Ruleset, Set, Statement, Table, Term, Values, Verdict, families,
    protocols, states,
};

atomos_error::error! {
    /// Why a ruleset's text was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A quoted string the line ends inside.
        #[error("line {line}: a quoted string the line ends inside")]
        Unterminated {
            /// The line.
            line: usize,
        },
        /// Something where something else belongs.
        #[error("line {line}: {found} where {expected} belongs")]
        Unexpected {
            /// The line.
            line: usize,
            /// What is there.
            found: String,
            /// What belongs there.
            expected: String,
        },
        /// The text ends inside something.
        #[error("the text ends where {expected} belongs")]
        Ended {
            /// What belongs there.
            expected: String,
        },
        /// A construct of nftables' language the evaluation does not model:
        /// read, it would be passed over by the proof.
        #[error("line {line}: {what}, which the proof does not model")]
        Unmodelled {
            /// The line.
            line: usize,
            /// The construct.
            what: String,
        },
        /// A value its field cannot hold.
        #[error("line {line}: {value:?} is no {what}")]
        Value {
            /// The line.
            line: usize,
            /// The value, as written.
            value: String,
            /// What the field holds.
            what: &'static str,
        },
        /// A name a table declares twice.
        #[error("line {line}: {name} is declared twice in its table")]
        Twice {
            /// The line of the second.
            line: usize,
            /// The name.
            name: String,
        },
    }
}

/// Read `input`, a ruleset as nftables reads a file.
///
/// # Errors
///
/// [`Error`], naming the line: text that is not nftables' language, a
/// construct the proof does not model, a value its field cannot hold, a
/// name declared twice.
pub fn read(input: &str) -> Result<Ruleset, Error> {
    let mut reader = Reader::new(input)?;
    let mut ruleset = Ruleset {
        flushes: false,
        tables: Vec::new(),
        includes: Vec::new(),
    };
    while let Some(token) = reader.next_significant() {
        let line = token.line;
        match reader.word_of(&token)?.as_str() {
            // A flush after a table would take it away again, which the
            // proof would not see: only the file's first statement flushes.
            "flush"
                if ruleset.flushes
                    || !ruleset.tables.is_empty()
                    || !ruleset.includes.is_empty() =>
            {
                return Err(Error::Unmodelled {
                    line,
                    what: "`flush` after the file's beginning".to_owned(),
                });
            }
            "flush" => {
                reader.keyword("ruleset")?;
                reader.end_of_statement()?;
                ruleset.flushes = true;
            }
            "table" => ruleset.tables.push(reader.table(line)?),
            "include" => ruleset.includes.push(reader.include(line)?),
            other => return Err(unmodelled(line, other)),
        }
    }
    Ok(ruleset)
}

/// Read `input` as a file of run time's elements -- what a program writes
/// for a ruleset to include after its tables, and loads by `nft -f` -- into
/// `filled`, the elements each set of `ruleset` holds by its table's and
/// its own name: `flush set inet <table> <set>` empties the set, `add
/// element inet <table> <set> { ... }` adds its elements, each in the
/// order the file says it, as the kernel applies them. Every set named is
/// one a table of `ruleset` declares, of IP addresses: its elements read as
/// its key's. The sets it names, by their table's name and their own.
///
/// # Errors
///
/// [`Error`], naming the line: another statement, a family but `inet`, a
/// set no table declares, a value its key cannot hold.
pub fn elements(
    input: &str,
    ruleset: &Ruleset,
    filled: &mut BTreeMap<(String, String), Vec<Interval>>,
) -> Result<BTreeSet<(String, String)>, Error> {
    let mut reader = Reader::new(input)?;
    let mut named = BTreeSet::new();
    while let Some(token) = reader.next_significant() {
        let line = token.line;
        let adds = match reader.word_of(&token)?.as_str() {
            "flush" => false,
            "add" => true,
            other => return Err(unmodelled(line, other)),
        };
        reader.keyword(if adds { "element" } else { "set" })?;
        let (family, at) = reader.word("the set's family")?;
        if family != "inet" {
            return Err(Error::Unmodelled {
                line: at,
                what: format!("a set of the family `{family}`"),
            });
        }
        let (table, _) = reader.word("the set's table")?;
        let (name, at) = reader.word("the set's name")?;
        let key = ruleset
            .tables
            .iter()
            .filter(|declared| declared.name == table)
            .flat_map(|declared| &declared.sets)
            .find(|set| set.name == name)
            .map(|set| set.key)
            .ok_or_else(|| Error::Unexpected {
                line: at,
                found: format!("the set {name} of the table {table}"),
                expected: "a set the ruleset declares".to_owned(),
            })?;
        let field = match key {
            Key::Ipv4 => Field::Ipv4Source,
            Key::Ipv6 => Field::Ipv6Source,
            Key::Ether => {
                return Err(Error::Unmodelled {
                    line: at,
                    what: "the elements of a set of hardware addresses".to_owned(),
                });
            }
            Key::Interface => {
                return Err(Error::Unmodelled {
                    line: at,
                    what: "the elements of a set of interfaces' names".to_owned(),
                });
            }
        };
        let set = (table, name);
        named.insert(set.clone());
        let held = filled.entry(set).or_default();
        if adds {
            held.extend(reader.several(|reader| reader.interval(field))?);
        } else {
            held.clear();
        }
        reader.end_of_statement()?;
    }
    Ok(named)
}

/// Read `input` as the declarations a file included in a table's body
/// holds: its sets, limits, counters, timeouts and variables.
pub(crate) fn declarations(input: &str, into: &mut Table) -> Result<(), Error> {
    let mut reader = Reader::new(input)?;
    while let Some(token) = reader.next_significant() {
        let line = token.line;
        let word = reader.word_of(&token)?;
        match word.as_str() {
            "chain" | "include" => {
                return Err(Error::Unmodelled {
                    line,
                    what: format!("`{word}` in an included file"),
                });
            }
            "define" | "redefine" => reader.variable(&word, line, &mut into.variables)?,
            _ => reader.declaration(&word, line, into)?,
        }
    }
    Ok(())
}

/// The tokens, and the place reached in them.
struct Reader<'t> {
    text: &'t str,
    tokens: Vec<Token>,
    at: usize,
}

impl<'t> Reader<'t> {
    /// A reader at the beginning of `text`, cut into tokens.
    fn new(text: &'t str) -> Result<Self, Error> {
        let tokens = cut(text).map_err(|untokenised| match untokenised {
            Untokenised::Unterminated(line) => Error::Unterminated { line },
            Untokenised::LoneBang(line) => Error::Unexpected {
                line,
                found: "`!`".to_owned(),
                expected: "`!=`".to_owned(),
            },
        })?;
        Ok(Self {
            text,
            tokens,
            at: 0,
        })
    }

    /// The next token, comments and separators passed over: the beginning
    /// of the next statement.
    fn next_significant(&mut self) -> Option<Token> {
        while let Some(token) = self.tokens.get(self.at) {
            self.at += 1;
            match token.kind {
                Kind::Newline | Kind::Comment(_) | Kind::Punctuation(";") => {}
                _ => return Some(token.clone()),
            }
        }
        None
    }

    /// The next token, whatever it is.
    fn next(&mut self, expected: &str) -> Result<Token, Error> {
        let token = self
            .tokens
            .get(self.at)
            .cloned()
            .ok_or_else(|| Error::Ended {
                expected: expected.to_owned(),
            })?;
        self.at += 1;
        Ok(token)
    }

    /// The next token, not taken.
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    /// Whether the next token is `kind`; taken if it is.
    fn taken(&mut self, kind: &Kind) -> bool {
        if self.peek().is_some_and(|token| &token.kind == kind) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    /// Whether the next token is the word `word`; taken if it is.
    fn taken_word(&mut self, word: &str) -> bool {
        self.taken(&Kind::Word(word.to_owned()))
    }

    /// `token` as a word, refused otherwise.
    fn word_of(&self, token: &Token) -> Result<String, Error> {
        match &token.kind {
            Kind::Word(word) => Ok(word.clone()),
            _ => Err(self.unexpected(token, "a word")),
        }
    }

    /// The next token, which must be a word.
    fn word(&mut self, expected: &str) -> Result<(String, usize), Error> {
        let token = self.next(expected)?;
        match &token.kind {
            Kind::Word(word) => Ok((word.clone(), token.line)),
            _ => Err(self.unexpected(&token, expected)),
        }
    }

    /// The next token, which must be the word `word`.
    fn keyword(&mut self, word: &str) -> Result<usize, Error> {
        let token = self.next(&format!("`{word}`"))?;
        if token.kind == Kind::Word(word.to_owned()) {
            Ok(token.line)
        } else {
            Err(self.unexpected(&token, &format!("`{word}`")))
        }
    }

    /// The next token, which must be `punctuation`.
    fn punctuation(&mut self, punctuation: &'static str) -> Result<(), Error> {
        let token = self.next(&format!("`{punctuation}`"))?;
        if token.kind == Kind::Punctuation(punctuation) {
            Ok(())
        } else {
            Err(self.unexpected(&token, &format!("`{punctuation}`")))
        }
    }

    /// The next token, which must be a quoted string.
    fn quoted(&mut self, expected: &str) -> Result<String, Error> {
        let token = self.next(expected)?;
        match token.kind {
            Kind::Quoted(quoted) => Ok(quoted),
            _ => Err(self.unexpected(&token, expected)),
        }
    }

    /// The end of a statement: a line's end, a `;`, a comment, or the end
    /// of the text -- or a `}` that closes what holds it, not taken.
    fn end_of_statement(&mut self) -> Result<(), Error> {
        match self.peek() {
            None => Ok(()),
            Some(token) => match token.kind {
                Kind::Newline | Kind::Comment(_) | Kind::Punctuation(";") => {
                    self.at += 1;
                    Ok(())
                }
                Kind::Punctuation("}") => Ok(()),
                _ => {
                    let token = token.clone();
                    Err(self.unexpected(&token, "the end of the statement"))
                }
            },
        }
    }

    /// The refusal of `token` where `expected` belongs.
    fn unexpected(&self, token: &Token, expected: &str) -> Error {
        Error::Unexpected {
            line: token.line,
            found: self.said(token),
            expected: expected.to_owned(),
        }
    }

    /// `token` as a refusal quotes it.
    fn said(&self, token: &Token) -> String {
        match &token.kind {
            Kind::Newline => "the end of the line".to_owned(),
            Kind::Comment(_) => "a comment".to_owned(),
            _ => format!("`{}`", &self.text[token.start..token.end]),
        }
    }

    /// `include "path"`, its keyword taken.
    fn include(&mut self, line: usize) -> Result<Include, Error> {
        let path = self.quoted("the path of the file included")?;
        self.end_of_statement()?;
        Ok(Include { path, line })
    }

    /// `table inet <name> { ... }`, its keyword taken.
    fn table(&mut self, line: usize) -> Result<Table, Error> {
        let (family, at) = self.word("the table's family")?;
        if family != "inet" {
            return Err(Error::Unmodelled {
                line: at,
                what: format!("a table of the family `{family}`"),
            });
        }
        let (name, _) = self.word("the table's name")?;
        self.punctuation("{")?;
        let mut table = Table {
            name,
            line,
            sets: Vec::new(),
            limits: Vec::new(),
            counters: Vec::new(),
            timeouts: Vec::new(),
            includes: Vec::new(),
            variables: BTreeMap::new(),
            chains: Vec::new(),
        };
        loop {
            let token = self.next_significant().ok_or_else(|| Error::Ended {
                expected: format!("the end of the table {}", table.name),
            })?;
            if token.kind == Kind::Punctuation("}") {
                break;
            }
            let word = self.word_of(&token)?;
            // nftables binds a rule's `$x` to the variable as it stands
            // where the rule is: one defined, redefined or included after a
            // chain would hold another value for the chains above it than
            // the evaluation, which takes the last for all, gives them.
            let binding = matches!(word.as_str(), "include" | "define" | "redefine");
            if binding && !table.chains.is_empty() {
                return Err(Error::Unmodelled {
                    line: token.line,
                    what: format!("`{word}` after a chain of the table"),
                });
            }
            match word.as_str() {
                "define" | "redefine" => {
                    self.variable(&word, token.line, &mut table.variables)?;
                }
                "chain" => {
                    let chain = self.chain(token.line)?;
                    if table.chains.iter().any(|known| known.name == chain.name) {
                        return Err(Error::Twice {
                            line: chain.line,
                            name: chain.name,
                        });
                    }
                    table.chains.push(chain);
                }
                "include" => {
                    let include = self.include(token.line)?;
                    table.includes.push(include);
                }
                _ => self.declaration(&word, token.line, &mut table)?,
            }
        }
        self.end_of_statement()?;
        Ok(table)
    }

    /// `define <name> = "<limit>"`, or `redefine` of one defined before, its
    /// keyword `word` taken: a variable of `variables` that names a limit,
    /// the one value the subset gives a variable.
    fn variable(
        &mut self,
        word: &str,
        line: usize,
        variables: &mut BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let (name, _) = self.word("the variable's name")?;
        self.punctuation("=")?;
        let value = self.quoted("the name of a limit")?;
        let defined = variables.contains_key(&name);
        if word == "define" && defined {
            return Err(Error::Twice { line, name });
        }
        if word == "redefine" && !defined {
            return Err(Error::Unmodelled {
                line,
                what: format!("`redefine {name}`, which no `define` before it names"),
            });
        }
        variables.insert(name, value);
        self.end_of_statement()
    }

    /// A set, limit, counter or timeout declared in `table`, its keyword
    /// `word` taken.
    fn declaration(&mut self, word: &str, line: usize, table: &mut Table) -> Result<(), Error> {
        if word == "ct" {
            self.keyword("timeout")?;
        }
        let (name, _) = self.word("the name of what is declared")?;
        if word == "set" {
            let set = self.set(name, line)?;
            // A set declared again as it was is the one set: nftables adds
            // what exists already as it is, and refuses only another
            // definition under its name.
            let again = table.sets.iter().find(|known| known.name == set.name);
            let declared = table.limits.iter().any(|limit| limit.name == set.name)
                || table.counters.contains(&set.name)
                || table.timeouts.contains(&set.name)
                || again.is_some_and(|known| {
                    (known.key, known.constant, &known.elements)
                        != (set.key, set.constant, &set.elements)
                });
            if declared {
                return Err(Error::Twice {
                    line,
                    name: set.name,
                });
            }
            if again.is_none() {
                table.sets.push(set);
            }
            return self.end_of_statement();
        }
        let declared = table.sets.iter().any(|set| set.name == name)
            || table.limits.iter().any(|limit| limit.name == name)
            || table.counters.contains(&name)
            || table.timeouts.contains(&name);
        if declared {
            return Err(Error::Twice { line, name });
        }
        match word {
            "limit" => {
                let limit = self.limit(name, line)?;
                table.limits.push(limit);
            }
            "counter" => {
                self.punctuation("{")?;
                self.closing("the end of the counter")?;
                table.counters.push(name);
            }
            "ct" => {
                self.punctuation("{")?;
                self.skipped_block()?;
                table.timeouts.push(name);
            }
            other => return Err(unmodelled(line, other)),
        }
        self.end_of_statement()
    }

    /// The `}` that closes a block, separators before it passed over.
    fn closing(&mut self, expected: &str) -> Result<(), Error> {
        let token = self.next_significant().ok_or_else(|| Error::Ended {
            expected: expected.to_owned(),
        })?;
        if token.kind == Kind::Punctuation("}") {
            Ok(())
        } else {
            Err(self.unexpected(&token, expected))
        }
    }

    /// A block whose content the evaluation does not read -- a timeout
    /// policy's -- up to its `}`, its `{` taken.
    fn skipped_block(&mut self) -> Result<(), Error> {
        let mut depth = 1;
        while depth > 0 {
            let token = self.next("the end of the block")?;
            match token.kind {
                Kind::Punctuation("{") => depth += 1,
                Kind::Punctuation("}") => depth -= 1,
                _ => {}
            }
        }
        Ok(())
    }

    /// `set <name> { ... }`, its name taken.
    fn set(&mut self, name: String, line: usize) -> Result<Set, Error> {
        self.punctuation("{")?;
        let mut key = None;
        let mut constant = false;
        let mut elements = None;
        loop {
            let token = self.next_significant().ok_or_else(|| Error::Ended {
                expected: format!("the end of the set {name}"),
            })?;
            if token.kind == Kind::Punctuation("}") {
                break;
            }
            match self.word_of(&token)?.as_str() {
                "type" => {
                    let (kind, at) = self.word("the set's type")?;
                    key = Some(match kind.as_str() {
                        "ipv4_addr" => Key::Ipv4,
                        "ipv6_addr" => Key::Ipv6,
                        "ether_addr" => Key::Ether,
                        "ifname" => Key::Interface,
                        _ => {
                            return Err(Error::Unmodelled {
                                line: at,
                                what: format!("a set of `{kind}`"),
                            });
                        }
                    });
                }
                "flags" => loop {
                    let (flag, at) = self.word("a flag")?;
                    match flag.as_str() {
                        "constant" => constant = true,
                        "dynamic" | "timeout" | "interval" => {}
                        _ => {
                            return Err(Error::Unmodelled {
                                line: at,
                                what: format!("the set flag `{flag}`"),
                            });
                        }
                    }
                    if !self.taken(&Kind::Punctuation(",")) {
                        break;
                    }
                },
                "timeout" => {
                    self.word("a duration")?;
                }
                "size" | "gc-interval" => {
                    self.word("a number")?;
                }
                "elements" => {
                    let kind = key.ok_or_else(|| Error::Unexpected {
                        line: token.line,
                        found: "`elements`".to_owned(),
                        expected: "the set's type first".to_owned(),
                    })?;
                    self.punctuation("=")?;
                    let field = match kind {
                        Key::Ipv4 => Field::Ipv4Source,
                        Key::Ipv6 => Field::Ipv6Source,
                        Key::Interface => Field::InputInterface,
                        Key::Ether => {
                            return Err(Error::Unmodelled {
                                line: token.line,
                                what: "the elements of a set of hardware addresses".to_owned(),
                            });
                        }
                    };
                    elements = Some(if kind == Key::Interface {
                        Values::Names(self.several(Self::element_name)?)
                    } else {
                        Values::Intervals(self.several(|reader| reader.interval(field))?)
                    });
                }
                other => return Err(unmodelled(token.line, other)),
            }
            self.end_of_statement()?;
        }
        let key = key.ok_or(Error::Unexpected {
            line,
            found: format!("the set {name} without a type"),
            expected: "`type`".to_owned(),
        })?;
        Ok(Set {
            name,
            line,
            key,
            constant,
            elements,
        })
    }

    /// `limit <name> { rate [over] ... }`, its name taken.
    fn limit(&mut self, name: String, line: usize) -> Result<Limit, Error> {
        self.punctuation("{")?;
        let token = self.next_significant().ok_or_else(|| Error::Ended {
            expected: "the limit's rate".to_owned(),
        })?;
        if token.kind != Kind::Word("rate".to_owned()) {
            return Err(self.unexpected(&token, "`rate`"));
        }
        let over = self.rate()?;
        self.end_of_statement()?;
        self.closing("the end of the limit")?;
        Ok(Limit { name, line, over })
    }

    /// A rate after `rate`: `[over] <n>[ <unit>]/<window> [burst <n>
    /// <unit>]`; whether it is `over`.
    fn rate(&mut self) -> Result<bool, Error> {
        let over = self.taken_word("over");
        let (amount, line) = self.word("a rate")?;
        let per = if amount.contains('/') {
            amount
        } else {
            amount.parse::<u64>().map_err(|_| Error::Value {
                line,
                value: amount.clone(),
                what: "rate",
            })?;
            self.word("a rate's unit")?.0
        };
        let (count, window) = per.split_once('/').ok_or_else(|| Error::Value {
            line,
            value: per.clone(),
            what: "rate",
        })?;
        let counted =
            count.parse::<u64>().is_ok() || matches!(count, "bytes" | "kbytes" | "mbytes");
        if !counted || !matches!(window, "second" | "minute" | "hour" | "day" | "week") {
            return Err(Error::Value {
                line,
                value: per,
                what: "rate",
            });
        }
        if self.taken_word("burst") {
            self.word("a burst")?;
            self.word("a burst's unit")?;
        }
        Ok(over)
    }

    /// `chain <name> { ... }`, its keyword taken.
    fn chain(&mut self, line: usize) -> Result<Chain, Error> {
        let (name, _) = self.word("the chain's name")?;
        self.punctuation("{")?;
        let mut chain = Chain {
            name,
            line,
            base: None,
            rules: Vec::new(),
        };
        loop {
            let token = self.next_significant().ok_or_else(|| Error::Ended {
                expected: format!("the end of the chain {}", chain.name),
            })?;
            if token.kind == Kind::Punctuation("}") {
                break;
            }
            if token.kind == Kind::Word("type".to_owned()) && chain.rules.is_empty() {
                if chain.base.is_some() {
                    return Err(Error::Twice {
                        line: token.line,
                        name: format!("the type of the chain {}", chain.name),
                    });
                }
                chain.base = Some(self.base()?);
                continue;
            }
            self.at -= 1;
            chain.rules.push(self.rule()?);
        }
        self.end_of_statement()?;
        Ok(chain)
    }

    /// `type <kind> hook <hook> priority <priority>; policy <policy>;`,
    /// its keyword taken.
    fn base(&mut self) -> Result<Base, Error> {
        let (kind, line) = self.word("the chain's type")?;
        let kind = match kind.as_str() {
            "filter" => ChainKind::Filter,
            "nat" => ChainKind::Nat,
            "route" => ChainKind::Route,
            _ => return Err(unmodelled(line, &format!("type {kind}"))),
        };
        self.keyword("hook")?;
        let (hook, line) = self.word("the hook")?;
        let hook = match hook.as_str() {
            "prerouting" => Hook::Prerouting,
            "input" => Hook::Input,
            "forward" => Hook::Forward,
            "output" => Hook::Output,
            "postrouting" => Hook::Postrouting,
            _ => return Err(unmodelled(line, &format!("hook {hook}"))),
        };
        self.keyword("priority")?;
        let (priority, line) = self.word("the priority")?;
        let priority = match priority.as_str() {
            "raw" => -300,
            "mangle" => -150,
            "dstnat" => -100,
            "filter" => 0,
            "security" => 50,
            "srcnat" => 100,
            number => number.parse::<i32>().map_err(|_| Error::Value {
                line,
                value: number.to_owned(),
                what: "priority",
            })?,
        };
        self.punctuation(";")?;
        self.keyword("policy")?;
        let (policy, line) = self.word("the policy")?;
        let policy = match policy.as_str() {
            "accept" => Policy::Accept,
            "drop" => Policy::Drop,
            _ => return Err(unmodelled(line, &format!("policy {policy}"))),
        };
        self.punctuation(";")?;
        Ok(Base {
            kind,
            hook,
            priority,
            policy,
        })
    }

    /// One rule, up to the end of its statement.
    fn rule(&mut self) -> Result<Rule, Error> {
        let first = self.next("a rule")?;
        self.at -= 1;
        let mut terms = Vec::new();
        let mut last = first.end;
        let mut comment = None;
        loop {
            match self.peek().map(|token| token.kind.clone()) {
                None | Some(Kind::Newline | Kind::Punctuation(";")) => {
                    self.at += 1;
                    break;
                }
                Some(Kind::Punctuation("}")) => break,
                Some(Kind::Comment(text)) => {
                    comment = Some(text);
                    self.at += 1;
                    self.end_of_statement()?;
                    break;
                }
                Some(_) => {
                    terms.push(self.term()?);
                    last = self.tokens[self.at - 1].end;
                }
            }
        }
        if !matches!(terms.last(), Some(Term::Verdict(_)))
            && terms.iter().any(|term| matches!(term, Term::Verdict(_)))
        {
            return Err(Error::Unexpected {
                line: first.line,
                found: "a term after the verdict".to_owned(),
                expected: "the end of the rule".to_owned(),
            });
        }
        Ok(Rule {
            line: first.line,
            text: self.text[first.start..last].trim().to_owned(),
            comment,
            terms,
        })
    }

    /// One term of a rule.
    fn term(&mut self) -> Result<Term, Error> {
        let (word, line) = self.word("a term of the rule")?;
        let term = match word.as_str() {
            "accept" => Term::Verdict(Verdict::Accept),
            "drop" => Term::Verdict(Verdict::Drop),
            "reject" => {
                let reset =
                    self.taken_word("with") && self.taken_word("tcp") && self.taken_word("reset");
                if !reset {
                    return Err(Error::Unmodelled {
                        line,
                        what: "a `reject` other than `reject with tcp reset`".to_owned(),
                    });
                }
                Term::Verdict(Verdict::Reset)
            }
            "redirect" => {
                // To a port of its own, or a range of addresses: a
                // translation of the port the evaluation does not follow.
                if self.peek_word("to") {
                    let (_, line) = self.word("`to`")?;
                    return Err(unmodelled(line, "redirect to"));
                }
                Term::Verdict(Verdict::Redirect)
            }
            "synproxy" => {
                self.synproxy()?;
                Term::Verdict(Verdict::Synproxy)
            }
            "counter" => {
                if self.taken_word("name") {
                    self.quoted("the counter's name")?;
                }
                Term::Statement(Statement::Counter)
            }
            "log" => {
                self.log()?;
                Term::Statement(Statement::Log)
            }
            "notrack" => Term::Statement(Statement::Notrack),
            "masquerade" => Term::Statement(Statement::Masquerade),
            "limit" => self.limit_term()?,
            "update" | "add" => Term::Match(self.update()?),
            "@th" => Term::Match(self.carried()?),
            "fib" => Term::Match(self.fib()?),
            "meta" if self.peek_word("mark") => self.mark()?,
            "ct" if self.peek_word("mark") => self.connection_mark(line)?,
            "ct" if self.peek_word("expiration") => {
                self.keyword("expiration")?;
                Term::Match(self.expiration()?)
            }
            "ct" if self.peek_word("timeout") => {
                self.keyword("timeout")?;
                self.keyword("set")?;
                Term::Statement(Statement::Timeout(self.quoted("the timeout's name")?))
            }
            "tcp" if self.peek_word("flags") => {
                self.keyword("flags")?;
                Term::Match(self.flags()?)
            }
            "tcp" if self.peek_words(&["window", "set"]) => {
                self.keyword("window")?;
                self.keyword("set")?;
                let (written, line) = self.word("a window")?;
                let window = written.parse::<u16>().map_err(|_| Error::Value {
                    line,
                    value: written.clone(),
                    what: "window",
                })?;
                Term::Statement(Statement::Window(window))
            }
            "tcp" if self.peek_word("option") => {
                for word in ["option", "maxseg", "size", "set", "rt", "mtu"] {
                    self.keyword(word)?;
                }
                Term::Statement(Statement::ClampSegment)
            }
            "exthdr" => {
                let (header, line) = self.word("an extension header")?;
                if header != "frag" {
                    return Err(unmodelled(line, &format!("exthdr {header}")));
                }
                let (test, line) = self.word("`exists`")?;
                if test != "exists" {
                    return Err(unmodelled(line, &format!("exthdr frag {test}")));
                }
                Term::Match(Match::Ipv6Fragment)
            }
            "ip" if self.peek_word("frag-off") => {
                self.keyword("frag-off")?;
                self.punctuation("&")?;
                self.keyword("0x3fff")?;
                self.punctuation("!=")?;
                self.keyword("0")?;
                Term::Match(Match::Fragment)
            }
            _ => {
                self.at -= 1;
                Term::Match(self.comparison()?)
            }
        };
        Ok(term)
    }

    /// Whether the next token is the word `word`, not taken.
    fn peek_word(&self, word: &str) -> bool {
        self.peek_words(&[word])
    }

    /// Whether the next tokens are the words `words`, in order, none taken.
    fn peek_words(&self, words: &[&str]) -> bool {
        words.iter().enumerate().all(|(ahead, word)| {
            self.tokens
                .get(self.at + ahead)
                .is_some_and(|token| token.kind == Kind::Word((*word).to_owned()))
        })
    }

    /// `synproxy`'s options, its keyword taken.
    fn synproxy(&mut self) -> Result<(), Error> {
        loop {
            if self.taken_word("mss") || self.taken_word("wscale") {
                self.word("a number")?;
            } else if !(self.taken_word("timestamp") || self.taken_word("sack-perm")) {
                return Ok(());
            }
        }
    }

    /// `log`'s options, its keyword taken.
    fn log(&mut self) -> Result<(), Error> {
        loop {
            if self.taken_word("prefix") {
                self.quoted("the log's prefix")?;
            } else if self.taken_word("level") {
                self.word("a level")?;
            } else {
                return Ok(());
            }
        }
    }

    /// `limit rate ...`, `limit name "x"` or `limit name $x`, its keyword
    /// taken.
    fn limit_term(&mut self) -> Result<Term, Error> {
        if self.taken_word("name") {
            let token = self.next("the limit's name")?;
            let named = match &token.kind {
                Kind::Quoted(name) => Some(Match::NamedLimit(name.clone())),
                Kind::Word(word) => word
                    .strip_prefix('$')
                    .filter(|variable| !variable.is_empty())
                    .map(|variable| Match::LimitOf(variable.to_owned())),
                _ => None,
            };
            return named
                .map(Term::Match)
                .ok_or_else(|| self.unexpected(&token, "the limit's name"));
        }
        self.keyword("rate")?;
        let over = self.rate()?;
        Ok(Term::Match(Match::Limit { over }))
    }

    /// `update @set { key [meter] }`, its keyword taken.
    fn update(&mut self) -> Result<Match, Error> {
        let (set, line) = self.word("the set written")?;
        let set = set
            .strip_prefix('@')
            .ok_or_else(|| Error::Value {
                line,
                value: set.clone(),
                what: "set, `@<name>`",
            })?
            .to_owned();
        self.punctuation("{")?;
        let key = self.selector()?;
        let key = match key {
            Field::Ipv4Source | Field::Ipv4Destination | Field::HardwareSource => key,
            // An address of IPv6 under a mask, its prefix, as atomos writes
            // it (`and`) and as nftables prints it back (`&`): which key a
            // set's element is changes only whose meter it is, which the
            // evaluation asks of run time whatever the key.
            Field::Ipv6Source | Field::Ipv6Destination => {
                if self.taken_word("and") || self.taken(&Kind::Punctuation("&")) {
                    self.word("a mask")?;
                }
                key
            }
            _ => {
                return Err(Error::Unmodelled {
                    line,
                    what: "a set keyed by that field".to_owned(),
                });
            }
        };
        let meter = if self.taken_word("limit") {
            self.keyword("rate")?;
            Some(if self.rate()? {
                Meter::RateOver
            } else {
                Meter::RateWithin
            })
        } else if self.taken_word("ct") {
            self.keyword("count")?;
            self.keyword("over")?;
            self.word("a count")?;
            Some(Meter::CountOver)
        } else {
            None
        };
        // A counter of the element's own counts what matched it and
        // decides nothing.
        self.taken_word("counter");
        self.punctuation("}")?;
        Ok(Match::Update { set, key, meter })
    }

    /// `@th,<offset>,<length> <value>`, its `@th` taken: bits of what the
    /// transport header carries, compared with a value.
    fn carried(&mut self) -> Result<Match, Error> {
        self.punctuation(",")?;
        let (offset, line) = self.word("the first bit")?;
        let offset = offset.parse::<u32>().map_err(|_| Error::Value {
            line,
            value: offset.clone(),
            what: "bit offset",
        })?;
        self.punctuation(",")?;
        let (length, line) = self.word("the number of bits")?;
        let length = length
            .parse::<u32>()
            .ok()
            .filter(|length| (1..=128).contains(length))
            .ok_or_else(|| Error::Value {
                line,
                value: length.clone(),
                what: "number of bits from 1 to 128",
            })?;
        let (value, line) = self.word("the value compared with")?;
        let value = match value.strip_prefix("0x") {
            Some(hexadecimal) => u128::from_str_radix(hexadecimal, 16),
            None => value.parse::<u128>(),
        }
        .map_err(|_| Error::Value {
            line,
            value: value.clone(),
            what: "value in decimal or `0x` hexadecimal",
        })?;
        Ok(Match::Carried {
            offset,
            length,
            value,
        })
    }

    /// `fib <saddr|daddr>[ . mark][ . iif] <type ...|oif missing>`, its
    /// keyword taken.
    fn fib(&mut self) -> Result<Match, Error> {
        let (address, line) = self.word("`saddr` or `daddr`")?;
        let source = match address.as_str() {
            "saddr" => true,
            "daddr" => false,
            _ => return Err(unmodelled(line, &format!("fib {address}"))),
        };
        let mut per_interface = false;
        while self.taken_word(".") {
            let (key, line) = self.word("`mark` or `iif`")?;
            match key.as_str() {
                "mark" => {}
                "iif" => per_interface = true,
                _ => return Err(unmodelled(line, &format!("fib {address} . {key}"))),
            }
        }
        let (result, line) = self.word("`type` or `oif`")?;
        match result.as_str() {
            "oif" if source => {
                self.keyword("missing")?;
                Ok(Match::ReversePathMissing {
                    strict: per_interface,
                })
            }
            "type" => {
                let negated = self.taken(&Kind::Punctuation("!="));
                let kinds = self.address_kinds()?;
                if source {
                    if per_interface {
                        return Err(unmodelled(line, "fib saddr . iif type"));
                    }
                    Ok(Match::Source { negated, kinds })
                } else {
                    Ok(Match::Destination {
                        per_interface,
                        negated,
                        kinds,
                    })
                }
            }
            _ => Err(unmodelled(line, &format!("fib {address} {result}"))),
        }
    }

    /// The kinds of address `fib ... type` compares with, one or a set.
    fn address_kinds(&mut self) -> Result<Vec<AddressKind>, Error> {
        let words = self.several(|reader| reader.word("an address's kind"))?;
        words
            .into_iter()
            .map(|(word, line)| match word.as_str() {
                "local" => Ok(AddressKind::Local),
                "broadcast" => Ok(AddressKind::Broadcast),
                "multicast" => Ok(AddressKind::Multicast),
                "unicast" => Ok(AddressKind::Unicast),
                _ => Err(Error::Unmodelled {
                    line,
                    what: format!("the address kind `{word}`"),
                }),
            })
            .collect()
    }

    /// One of what `one` reads, or a set of them `{ a, b }`, or a list
    /// `a,b`.
    fn several<T>(
        &mut self,
        mut one: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let braced = self.taken(&Kind::Punctuation("{"));
        let mut all = vec![one(self)?];
        while self.taken(&Kind::Punctuation(",")) {
            all.push(one(self)?);
        }
        if braced {
            self.punctuation("}")?;
        }
        Ok(all)
    }

    /// `meta mark set <n>` or `meta mark set iifname map { ... }`, `meta`
    /// taken.
    fn mark(&mut self) -> Result<Term, Error> {
        self.keyword("mark")?;
        self.keyword("set")?;
        if self.taken_word("iifname") {
            self.keyword("map")?;
            self.punctuation("{")?;
            let mut map = Vec::new();
            loop {
                let name = self.quoted("an interface's name")?;
                self.keyword(":")?;
                let (number, line) = self.word("a mark")?;
                map.push((name, mark_number(&number, line)?));
                if !self.taken(&Kind::Punctuation(",")) {
                    break;
                }
            }
            self.punctuation("}")?;
            return Ok(Term::Statement(Statement::MarkByInterface(map)));
        }
        let (number, line) = self.word("a mark")?;
        Ok(Term::Statement(Statement::Mark(mark_number(
            &number, line,
        )?)))
    }

    /// `ct mark & <mask> == <value>`, or `ct mark set ct mark | <bits>`, of
    /// the rule at `line`, `ct` taken: the two forms the evaluation models.
    /// A mark compared without a mask or with `!=`, or set to anything but
    /// itself with bits added, is refused.
    fn connection_mark(&mut self, line: usize) -> Result<Term, Error> {
        self.keyword("mark")?;
        let refused = |what: &str| Error::Unmodelled {
            line,
            what: what.to_owned(),
        };
        if self.taken_word("set") {
            let added = self.taken_word("ct")
                && self.taken_word("mark")
                && self.taken(&Kind::Punctuation("|"));
            if !added {
                return Err(refused(
                    "a connection's mark set to anything but itself with bits added",
                ));
            }
            return Ok(Term::Statement(Statement::ConnectionMark(
                self.mark_bits()?,
            )));
        }
        if !self.taken(&Kind::Punctuation("&")) {
            return Err(refused("a connection's mark compared without a mask"));
        }
        let mask = self.mark_bits()?;
        if self.taken(&Kind::Punctuation("!=")) {
            return Err(refused("a connection's mark compared with `!=`"));
        }
        self.punctuation("==")?;
        let value = self.mark_bits()?;
        if value & !mask != 0 {
            return Err(Error::Value {
                line,
                value: format!("{value:#010x}"),
                what: "value within its mask",
            });
        }
        Ok(Term::Match(Match::ConnectionMark { mask, value }))
    }

    /// Bits of a connection's mark, in `0x` hexadecimal of up to 32 bits,
    /// as nftables prints them.
    fn mark_bits(&mut self) -> Result<u32, Error> {
        let (written, line) = self.word("bits of a mark")?;
        written
            .strip_prefix("0x")
            .filter(|digits| {
                (1..=8).contains(&digits.len())
                    && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
            })
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .ok_or_else(|| Error::Value {
                line,
                value: written.clone(),
                what: "mark of up to 32 bits in `0x` hexadecimal",
            })
    }

    /// `[<comparison>] <time>`, after `ct expiration`: the comparison
    /// nftables prints, `==` where none is written, and the time.
    fn expiration(&mut self) -> Result<Match, Error> {
        let comparison = if self.taken(&Kind::Punctuation("==")) {
            Comparison::Equal
        } else if self.taken(&Kind::Punctuation("!=")) {
            Comparison::NotEqual
        } else if let Some(less) = [("<", true), (">", false)]
            .into_iter()
            .find_map(|(word, less)| self.taken_word(word).then_some(less))
        {
            // `<=` and `>=` are cut as the word and the `=` right after it.
            let at = self.tokens[self.at - 1].end;
            let or_equal = self.peek().is_some_and(|token| token.start == at)
                && self.taken(&Kind::Punctuation("="));
            match (less, or_equal) {
                (true, false) => Comparison::Less,
                (true, true) => Comparison::LessOrEqual,
                (false, false) => Comparison::Greater,
                (false, true) => Comparison::GreaterOrEqual,
            }
        } else {
            Comparison::Equal
        };
        let (written, line) = self.word("a time")?;
        let milliseconds = time(&written).ok_or_else(|| Error::Value {
            line,
            value: written.clone(),
            what: "time in days, hours, minutes, seconds and milliseconds",
        })?;
        Ok(Match::Expiration {
            comparison,
            milliseconds,
        })
    }

    /// `tcp flags & (a|b) <==|!=> c|d`, or `tcp flags <flag>`, `tcp flags`
    /// taken.
    fn flags(&mut self) -> Result<Match, Error> {
        if !self.taken(&Kind::Punctuation("&")) {
            let value = self.flag_list()?;
            return Ok(Match::Flags {
                mask: value,
                value: 0,
                negated: true,
            });
        }
        let parenthesised = self.taken(&Kind::Punctuation("("));
        let mask = self.flag_list()?;
        if parenthesised {
            self.punctuation(")")?;
        }
        let negated = if self.taken(&Kind::Punctuation("!=")) {
            true
        } else {
            self.punctuation("==")?;
            false
        };
        let value = self.flag_list()?;
        Ok(Match::Flags {
            mask,
            value,
            negated,
        })
    }

    /// TCP flags joined by `|`, or `0x0`.
    fn flag_list(&mut self) -> Result<u8, Error> {
        let mut flags = 0;
        loop {
            let (flag, line) = self.word("a TCP flag")?;
            flags |= match flag.as_str() {
                "fin" => 1,
                "syn" => 2,
                "rst" => 4,
                "psh" => 8,
                "ack" => 16,
                "urg" => 32,
                "0x0" => 0,
                _ => {
                    return Err(Error::Value {
                        line,
                        value: flag,
                        what: "TCP flag",
                    });
                }
            };
            if !self.taken(&Kind::Punctuation("|")) {
                return Ok(flags);
            }
        }
    }

    /// A field compared with values, or several concatenated with tuples
    /// of them, or a field looked up in a set.
    fn comparison(&mut self) -> Result<Match, Error> {
        let mut fields = vec![self.selector()?];
        while self.taken_word(".") {
            fields.push(self.selector()?);
        }
        let negated = self.taken(&Kind::Punctuation("!="));
        if fields.len() > 1 {
            return Ok(Match::Concatenation {
                tuples: self.tuples(&fields)?,
                fields,
                negated,
            });
        }
        let field = fields[0];
        if let Some(Token {
            kind: Kind::Word(word),
            ..
        }) = self.peek()
            && let Some(set) = word.strip_prefix('@')
        {
            let set = set.to_owned();
            self.at += 1;
            return Ok(Match::Member {
                field,
                negated,
                set,
            });
        }
        Ok(Match::Field {
            field,
            negated,
            values: self.values(field)?,
        })
    }

    /// The tuples of a concatenation, `{ a . b, c . d }`.
    fn tuples(&mut self, fields: &[Field]) -> Result<Vec<Vec<Values>>, Error> {
        self.punctuation("{")?;
        let mut tuples = Vec::new();
        loop {
            let mut tuple = Vec::new();
            for (index, field) in fields.iter().enumerate() {
                if index > 0 {
                    self.keyword(".")?;
                }
                tuple.push(self.value(*field)?);
            }
            tuples.push(tuple);
            if !self.taken(&Kind::Punctuation(",")) {
                break;
            }
        }
        self.punctuation("}")?;
        Ok(tuples)
    }

    /// The field a comparison reads.
    fn selector(&mut self) -> Result<Field, Error> {
        let (word, line) = self.word("a field")?;
        let field = match word.as_str() {
            "iif" | "iifname" => Field::InputInterface,
            "oif" | "oifname" => Field::OutputInterface,
            "meta" => {
                let (key, line) = self.word("a field of `meta`")?;
                match key.as_str() {
                    "nfproto" => Field::Family,
                    "l4proto" => Field::Protocol,
                    "skuid" => Field::SocketUser,
                    _ => return Err(unmodelled(line, &format!("meta {key}"))),
                }
            }
            "ip" | "ip6" | "ether" => {
                let (key, line) = self.word("`saddr` or `daddr`")?;
                match (word.as_str(), key.as_str()) {
                    ("ip", "saddr") => Field::Ipv4Source,
                    ("ip", "daddr") => Field::Ipv4Destination,
                    ("ip6", "saddr") => Field::Ipv6Source,
                    ("ip6", "daddr") => Field::Ipv6Destination,
                    ("ip6", "hoplimit") => Field::Ipv6HopLimit,
                    ("ether", "saddr") => Field::HardwareSource,
                    _ => return Err(unmodelled(line, &format!("{word} {key}"))),
                }
            }
            "tcp" | "udp" | "th" => {
                let (key, line) = self.word("`sport`, `dport` or `window`")?;
                match (word.as_str(), key.as_str()) {
                    ("tcp", "sport") => Field::TcpSourcePort,
                    ("tcp", "dport") => Field::TcpDestinationPort,
                    ("tcp", "window") => Field::TcpWindow,
                    ("udp", "sport") => Field::UdpSourcePort,
                    ("udp", "dport") => Field::UdpDestinationPort,
                    ("th", "dport") => Field::TransportDestinationPort,
                    _ => return Err(unmodelled(line, &format!("{word} {key}"))),
                }
            }
            "icmp" | "icmpv6" => {
                self.keyword("type")?;
                if word == "icmp" {
                    Field::IcmpType
                } else {
                    Field::Icmpv6Type
                }
            }
            "ct" => {
                let (key, line) = self.word("a field of `ct`")?;
                match key.as_str() {
                    "state" => Field::ConnectionState,
                    "direction" => Field::ConnectionDirection,
                    "original" => {
                        self.keyword("proto-dst")?;
                        Field::OriginalDestinationPort
                    }
                    _ => return Err(unmodelled(line, &format!("ct {key}"))),
                }
            }
            _ => return Err(unmodelled(line, &word)),
        };
        Ok(field)
    }

    /// The values a field is compared with: one, a set `{ a, b }`, or a
    /// list `a,b`.
    fn values(&mut self, field: Field) -> Result<Values, Error> {
        Ok(if field == Field::SocketUser {
            Values::Names(self.several(Self::account)?)
        } else if is_interface(field) {
            Values::Names(self.several(Self::name)?)
        } else {
            Values::Intervals(self.several(|reader| reader.interval(field))?)
        })
    }

    /// One value of `field`, in a tuple.
    fn value(&mut self, field: Field) -> Result<Values, Error> {
        Ok(if field == Field::SocketUser {
            Values::Names(vec![self.account()?])
        } else if is_interface(field) {
            Values::Names(vec![self.name()?])
        } else {
            Values::Intervals(vec![self.interval(field)?])
        })
    }

    /// An interface's name, quoted or not.
    fn name(&mut self) -> Result<String, Error> {
        let token = self.next("an interface's name")?;
        match token.kind {
            // nftables reads `*` at a name's end as "any name beginning so",
            // which the space models (`space::prefix_of`); a `*` elsewhere,
            // or `\` that makes a `*` a letter, it does not.
            Kind::Quoted(name) | Kind::Word(name) if crate::space::prefix_of(&name).is_some() => {
                Ok(name)
            }
            Kind::Quoted(name) | Kind::Word(name) if name.contains(['*', '\\']) => {
                Err(Error::Unmodelled {
                    line: token.line,
                    what: format!("the interfaces' pattern `{name}`"),
                })
            }
            Kind::Quoted(name) | Kind::Word(name) => Ok(name),
            _ => Err(self.unexpected(&token, "an interface's name")),
        }
    }

    /// An account's name, quoted or not, as `meta skuid` compares with
    /// it: nftables reads it as its number from the account database as
    /// the ruleset loads. A number written in its place is refused: the
    /// evaluation tells accounts apart by their names, and could not tell
    /// whether a number is the number of a name the ruleset gives.
    fn account(&mut self) -> Result<String, Error> {
        let token = self.next("an account's name")?;
        let (name, quoted) = match token.kind {
            Kind::Quoted(name) => (name, true),
            Kind::Word(name) => (name, false),
            _ => return Err(self.unexpected(&token, "an account's name")),
        };
        // nftables takes a word it finds no account of as a number --
        // `105`, `0x0`, a range `0-999` -- which the proof cannot tell from
        // an account's: only an account's name as Debian makes one is read,
        // a dash in it quoted, where nftables would read a range.
        let named = name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            })
            && (quoted || !name.contains('-'));
        if named {
            return Ok(name);
        }
        Err(Error::Unmodelled {
            line: token.line,
            what: if name
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_digit())
            {
                format!("a socket's owner by its number, `{name}`")
            } else {
                format!("a socket's owner by no account's name, `{name}`")
            },
        })
    }

    /// An interface's name among a set's elements. A pattern there nftables
    /// takes only in a set of intervals, as a range of names, which atomos
    /// writes none of: refused, so that a set's elements are names alone.
    fn element_name(&mut self) -> Result<String, Error> {
        let line = self.peek().map_or(0, |token| token.line);
        let name = self.name()?;
        if crate::space::prefix_of(&name).is_some() {
            return Err(Error::Unmodelled {
                line,
                what: format!("the interfaces' pattern `{name}` among a set's elements"),
            });
        }
        Ok(name)
    }

    /// One value of `field`, a field of numbers, as the interval of the
    /// numbers it stands for.
    fn interval(&mut self, field: Field) -> Result<Interval, Error> {
        let (written, line) = self.word("a value")?;
        let refused = |what: &'static str| Error::Value {
            line,
            value: written.clone(),
            what,
        };
        Ok(match field {
            // Compared with a number, which nftables refuses for an
            // interface and which atomos writes for none.
            Field::InputInterface
            | Field::OutputInterface
            | Field::HardwareSource
            | Field::SocketUser => {
                return Err(Error::Unmodelled {
                    line,
                    what: format!("`{}` compared with a value", field.word()),
                });
            }
            Field::Family => match written.as_str() {
                "ipv4" => Interval::of(families::IPV4),
                "ipv6" => Interval::of(families::IPV6),
                _ => return Err(refused("address family")),
            },
            Field::Protocol => protocol(&written).ok_or_else(|| refused("transport protocol"))?,
            Field::Ipv4Source | Field::Ipv4Destination => {
                ipv4(&written).ok_or_else(|| refused("IPv4 address"))?
            }
            Field::Ipv6Source | Field::Ipv6Destination => {
                ipv6(&written).ok_or_else(|| refused("IPv6 address"))?
            }
            Field::TcpSourcePort
            | Field::TcpDestinationPort
            | Field::UdpSourcePort
            | Field::UdpDestinationPort
            | Field::TransportDestinationPort
            | Field::OriginalDestinationPort => {
                range(&written, 65_535).ok_or_else(|| refused("port"))?
            }
            Field::TcpWindow => range(&written, 65_535).ok_or_else(|| refused("window"))?,
            Field::Ipv6HopLimit => range(&written, 255).ok_or_else(|| refused("hop limit"))?,
            Field::IcmpType => icmp_type(&written, false).ok_or_else(|| refused("ICMP type"))?,
            Field::Icmpv6Type => icmp_type(&written, true).ok_or_else(|| refused("ICMPv6 type"))?,
            Field::ConnectionState => {
                Interval::of(state(&written).ok_or_else(|| refused("connection state"))?)
            }
            Field::ConnectionDirection => match written.as_str() {
                "original" => Interval::of(0),
                "reply" => Interval::of(1),
                _ => return Err(refused("connection direction")),
            },
        })
    }
}

/// Whether `field`'s values are interfaces' names.
fn is_interface(field: Field) -> bool {
    matches!(field, Field::InputInterface | Field::OutputInterface)
}

/// A mark, in decimal or `0x` hexadecimal.
fn mark_number(written: &str, line: usize) -> Result<u32, Error> {
    let parsed = match written.strip_prefix("0x") {
        Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
        None => written.parse::<u32>(),
    };
    parsed.map_err(|_| Error::Value {
        line,
        value: written.to_owned(),
        what: "mark",
    })
}

/// A time as nftables writes one, in milliseconds: numbers each followed by
/// its unit, `d`, `h`, `m`, `s` or `ms` -- `2m`, `1h30m`, `500ms`.
fn time(written: &str) -> Option<u64> {
    let mut milliseconds: u64 = 0;
    let mut rest = written;
    while !rest.is_empty() {
        let digits = rest.find(|character: char| !character.is_ascii_digit())?;
        let number: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let letters = rest
            .find(|character: char| character.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit: u64 = match &rest[..letters] {
            "d" => 86_400_000,
            "h" => 3_600_000,
            "m" => 60_000,
            "s" => 1_000,
            "ms" => 1,
            _ => return None,
        };
        milliseconds = milliseconds.checked_add(number.checked_mul(unit)?)?;
        rest = &rest[letters..];
    }
    Some(milliseconds)
}

/// A transport protocol by its name or number.
fn protocol(written: &str) -> Option<Interval> {
    let number = match written {
        "icmp" => protocols::ICMP,
        "tcp" => protocols::TCP,
        "udp" => protocols::UDP,
        "icmpv6" => protocols::ICMPV6,
        number => number.parse::<u8>().ok()?.into(),
    };
    Some(Interval::of(number))
}

/// A connection state's number.
fn state(written: &str) -> Option<u128> {
    Some(match written {
        "invalid" => states::INVALID,
        "established" => states::ESTABLISHED,
        "related" => states::RELATED,
        "new" => states::NEW,
        "untracked" => states::UNTRACKED,
        _ => return None,
    })
}

/// A number or a range `a-b` of numbers up to `most`.
fn range(written: &str, most: u128) -> Option<Interval> {
    let number = |text: &str| text.parse::<u128>().ok().filter(|number| *number <= most);
    let (first, last) = if let Some((first, last)) = written.split_once('-') {
        (number(first)?, number(last)?)
    } else {
        let only = number(written)?;
        (only, only)
    };
    (first <= last).then_some(Interval { first, last })
}

/// An IPv4 address, prefix `a/n` or range `a-b`, as the interval of its
/// addresses' numbers.
fn ipv4(written: &str) -> Option<Interval> {
    let number = |text: &str| text.parse::<Ipv4Addr>().ok().map(u32::from);
    if let Some((address, length)) = written.split_once('/') {
        let length = length.parse::<u32>().ok().filter(|length| *length <= 32)?;
        let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
        let first = number(address)? & mask;
        return Some(Interval {
            first: first.into(),
            last: (first | !mask).into(),
        });
    }
    let (first, last) = if let Some((first, last)) = written.split_once('-') {
        (number(first)?, number(last)?)
    } else {
        let only = number(written)?;
        (only, only)
    };
    (first <= last).then_some(Interval {
        first: first.into(),
        last: last.into(),
    })
}

/// An IPv6 address, prefix `a/n` or range `a-b`, as the interval of its
/// addresses' numbers.
fn ipv6(written: &str) -> Option<Interval> {
    let number = |text: &str| text.parse::<Ipv6Addr>().ok().map(u128::from);
    if let Some((address, length)) = written.split_once('/') {
        let length = length.parse::<u32>().ok().filter(|length| *length <= 128)?;
        let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
        let first = number(address)? & mask;
        return Some(Interval {
            first,
            last: first | !mask,
        });
    }
    let (first, last) = if let Some((first, last)) = written.split_once('-') {
        (number(first)?, number(last)?)
    } else {
        let only = number(written)?;
        (only, only)
    };
    (first <= last).then_some(Interval { first, last })
}

/// The number of the `ICMPv6` type nftables names `name`, or writes as
/// that number: as the reader reads it in a rule.
#[must_use]
pub fn icmpv6_type(name: &str) -> Option<u128> {
    icmp_type(name, true).map(|interval| interval.first)
}

/// An ICMP type by its name in nftables' language, or its number; of
/// `ICMPv6` where `version_6`.
fn icmp_type(written: &str, version_6: bool) -> Option<Interval> {
    const ICMP: &[(&str, u128)] = &[
        ("echo-reply", 0),
        ("destination-unreachable", 3),
        ("source-quench", 4),
        ("redirect", 5),
        ("echo-request", 8),
        ("router-advertisement", 9),
        ("router-solicitation", 10),
        ("time-exceeded", 11),
        ("parameter-problem", 12),
        ("timestamp-request", 13),
        ("timestamp-reply", 14),
        ("info-request", 15),
        ("info-reply", 16),
        ("address-mask-request", 17),
        ("address-mask-reply", 18),
    ];
    const ICMPV6: &[(&str, u128)] = &[
        ("destination-unreachable", 1),
        ("packet-too-big", 2),
        ("time-exceeded", 3),
        ("parameter-problem", 4),
        ("echo-request", 128),
        ("echo-reply", 129),
        ("mld-listener-query", 130),
        ("mld-listener-report", 131),
        ("mld-listener-done", 132),
        ("mld-listener-reduction", 132),
        ("nd-router-solicit", 133),
        ("nd-router-advert", 134),
        ("nd-neighbor-solicit", 135),
        ("nd-neighbor-advert", 136),
        ("nd-redirect", 137),
        ("router-renumbering", 138),
        ("mld2-listener-report", 143),
    ];
    let named = if version_6 { ICMPV6 } else { ICMP };
    named
        .iter()
        .find(|(name, _)| *name == written)
        .map(|(_, number)| *number)
        .or_else(|| written.parse::<u8>().ok().map(u128::from))
        .map(Interval::of)
}

/// The refusal of `word`, a construct the proof does not model.
fn unmodelled(line: usize, word: &str) -> Error {
    Error::Unmodelled {
        line,
        what: format!("`{word}`"),
    }
}

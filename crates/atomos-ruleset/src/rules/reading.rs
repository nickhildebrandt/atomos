// SPDX-License-Identifier: Apache-2.0

//! [`read`]: the ruleset's text made data, the subset of nftables' language
//! the value is shown in ([`super::shown`]), and a refusal at its line for
//! anything else: the tests' form of a ruleset, and their oracle that what
//! a person is shown says the value (feature `text`; no program of
//! atomos's reads the text).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use super::tokens::{Kind, Token, Untokenised, cut};
use super::{
    AddressKind, Base, Chain, ChainKind, Comparison, Counter, Field, Hook, Interval, Key, Level,
    Limit, Match, Meter, Per, Policy, Rate, Rule, Ruleset, Set, Statement, Synproxy, Table, Term,
    TimedProtocol, TimedState, Timeout, Unit, Values, Verdict, families, make, states,
};

/// Why a ruleset's text was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// Read `input`, a ruleset as nftables reads a file.
///
/// # Errors
///
/// [`Error`], naming the line: text that is not nftables' language, a
/// construct the proof does not model, a value its field cannot hold, a
/// name declared twice.
pub fn read(input: &str) -> Result<Ruleset, Error> {
    let mut reader = Reader::new(input)?;
    let mut ruleset = Ruleset { tables: Vec::new() };
    while let Some(token) = reader.next_significant() {
        let line = token.line;
        match reader.word_of(&token)?.as_str() {
            "table" => ruleset.tables.push(reader.table(line)?),
            other => return Err(unmodelled(line, other)),
        }
    }
    Ok(ruleset)
}

/// Read `input` as a file of run time's elements -- what a program writes
/// and loads by `nft -f` as it runs -- into `filled`, the elements each set
/// of `ruleset` holds by its table's and its own name:
/// `flush set inet <table> <set>` empties the set,
/// `add element inet <table> <set> { ... }` adds its elements, each in the
/// order the file says it, as the kernel
/// applies them. Every set named is one a table of `ruleset` declares, of
/// IP addresses: its elements read as its key's. The sets it names, by
/// their table's name and their own.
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
            Key::Ipv4AndPort | Key::Ipv6AndPort => {
                return Err(Error::Unmodelled {
                    line: at,
                    what: "the elements of a set of addresses and ports".to_owned(),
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
            if word == "chain" {
                let chain = self.chain(token.line)?;
                if table.chains.iter().any(|known| known.name == chain.name) {
                    return Err(Error::Twice {
                        line: chain.line,
                        name: chain.name,
                    });
                }
                table.chains.push(chain);
            } else {
                self.declaration(&word, token.line, &mut table)?;
            }
        }
        self.end_of_statement()?;
        Ok(table)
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
            let same = again.is_some_and(|known| {
                Set {
                    line: set.line,
                    comment: set.comment.clone(),
                    ..known.clone()
                } == set
            });
            if !same && table.declares(&set.name) {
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
        if table.declares(&name) {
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
                table.counters.push(Counter {
                    name,
                    line,
                    comment: None,
                });
            }
            "ct" => {
                let timeout = self.timeout(name, line)?;
                table.timeouts.push(timeout);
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

    /// `ct timeout <name> { protocol <p>; l3proto ip; policy = { <state>:
    /// <seconds>, ... } }`, its name taken.
    fn timeout(&mut self, name: String, line: usize) -> Result<Timeout, Error> {
        self.punctuation("{")?;
        let mut protocol = None;
        let mut policy = Vec::new();
        loop {
            let token = self.next_significant().ok_or_else(|| Error::Ended {
                expected: format!("the end of the timeout policy {name}"),
            })?;
            if token.kind == Kind::Punctuation("}") {
                break;
            }
            match self.word_of(&token)?.as_str() {
                "protocol" => {
                    let (word, at) = self.word("a protocol")?;
                    protocol = Some(match word.as_str() {
                        "tcp" => TimedProtocol::Tcp,
                        "udp" => TimedProtocol::Udp,
                        _ => return Err(unmodelled(at, &format!("protocol {word}"))),
                    });
                }
                "l3proto" => {
                    let (word, at) = self.word("`ip`")?;
                    if word != "ip" {
                        return Err(unmodelled(at, &format!("l3proto {word}")));
                    }
                }
                "policy" => {
                    self.punctuation("=")?;
                    self.punctuation("{")?;
                    loop {
                        let (state, at) = self.word("a connection's state")?;
                        // `established:` is one word: `:` cuts none.
                        let state = if let Some(state) = state.strip_suffix(':') {
                            state.to_owned()
                        } else {
                            self.keyword(":")?;
                            state
                        };
                        let state = match state.as_str() {
                            "established" => TimedState::Established,
                            "unreplied" => TimedState::Unreplied,
                            "replied" => TimedState::Replied,
                            _ => return Err(unmodelled(at, &format!("the state {state}"))),
                        };
                        let (seconds, at) = self.word("seconds")?;
                        let seconds = seconds.parse::<u32>().map_err(|_| Error::Value {
                            line: at,
                            value: seconds.clone(),
                            what: "number of seconds",
                        })?;
                        policy.push((state, seconds));
                        if !self.taken(&Kind::Punctuation(",")) {
                            break;
                        }
                    }
                    self.punctuation("}")?;
                }
                other => return Err(unmodelled(token.line, other)),
            }
            self.end_of_statement()?;
        }
        let protocol = protocol.ok_or(Error::Unexpected {
            line,
            found: format!("the timeout policy {name} without a protocol"),
            expected: "`protocol`".to_owned(),
        })?;
        if policy.iter().any(|(state, _)| state.protocol() != protocol) {
            return Err(unmodelled(line, "a state of another protocol"));
        }
        Ok(Timeout {
            name,
            line,
            comment: None,
            protocol,
            policy,
        })
    }

    /// A set's `type`, the word taken: an address, a hardware address or
    /// an interface's name, or an address and a port (`ipv4_addr .
    /// inet_service`).
    fn set_key(&mut self) -> Result<Key, Error> {
        let (kind, at) = self.word("the set's type")?;
        let port = self.taken_word(".");
        if port {
            self.keyword("inet_service")?;
        }
        match (kind.as_str(), port) {
            ("ipv4_addr", false) => Ok(Key::Ipv4),
            ("ipv6_addr", false) => Ok(Key::Ipv6),
            ("ether_addr", false) => Ok(Key::Ether),
            ("ifname", false) => Ok(Key::Interface),
            ("ipv4_addr", true) => Ok(Key::Ipv4AndPort),
            ("ipv6_addr", true) => Ok(Key::Ipv6AndPort),
            _ => Err(Error::Unmodelled {
                line: at,
                what: format!("a set of `{kind}`"),
            }),
        }
    }

    /// `set <name> { ... }`, its name taken.
    fn set(&mut self, name: String, line: usize) -> Result<Set, Error> {
        self.punctuation("{")?;
        let mut set = Set {
            name,
            line,
            comment: None,
            key: Key::Ipv4,
            constant: false,
            interval: false,
            dynamic: false,
            timeout: None,
            sweep: None,
            size: None,
            elements: None,
        };
        let mut typed = false;
        let mut timed = false;
        loop {
            let token = self.next_significant().ok_or_else(|| Error::Ended {
                expected: format!("the end of the set {}", set.name),
            })?;
            if token.kind == Kind::Punctuation("}") {
                break;
            }
            match self.word_of(&token)?.as_str() {
                "type" => {
                    set.key = self.set_key()?;
                    typed = true;
                }
                "flags" => loop {
                    let (flag, at) = self.word("a flag")?;
                    match flag.as_str() {
                        "constant" => set.constant = true,
                        "dynamic" => set.dynamic = true,
                        "interval" => set.interval = true,
                        "timeout" => timed = true,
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
                "timeout" => set.timeout = Some(self.milliseconds()?),
                "gc-interval" => set.sweep = Some(self.milliseconds()?),
                "size" => {
                    let (size, at) = self.word("a number")?;
                    set.size = Some(size.parse::<u32>().map_err(|_| Error::Value {
                        line: at,
                        value: size.clone(),
                        what: "size",
                    })?);
                }
                "elements" => {
                    if !typed {
                        return Err(Error::Unexpected {
                            line: token.line,
                            found: "`elements`".to_owned(),
                            expected: "the set's type first".to_owned(),
                        });
                    }
                    self.punctuation("=")?;
                    let field = element_field(set.key, token.line)?;
                    set.elements = Some(if set.key == Key::Interface {
                        Values::Names(self.several(Self::element_name)?)
                    } else {
                        Values::Intervals(self.several(|reader| reader.interval(field))?)
                    });
                }
                other => return Err(unmodelled(token.line, other)),
            }
            self.end_of_statement()?;
        }
        if !typed {
            return Err(Error::Unexpected {
                line,
                found: format!("the set {} without a type", set.name),
                expected: "`type`".to_owned(),
            });
        }
        // A timeout gives a set the flag `timeout`, which the value says by
        // it: the flag alone, elements timed each their own way, is none
        // atomos writes.
        if timed && set.timeout.is_none() {
            return Err(Error::Unmodelled {
                line,
                what: "the flag `timeout` without a timeout".to_owned(),
            });
        }
        Ok(set)
    }

    /// A duration, `10m`, `5d`, `90s` or a number of seconds, in seconds.
    /// A duration, `1500ms` or as [`Self::duration`] reads it, in
    /// milliseconds.
    fn milliseconds(&mut self) -> Result<u32, Error> {
        let Some(Token {
            kind: Kind::Word(word),
            line,
            ..
        }) = self.peek()
        else {
            return Ok(self.duration()?.saturating_mul(1_000));
        };
        let (line, written) = (*line, word.clone());
        let Some(number) = written.strip_suffix("ms") else {
            let seconds = self.duration()?;
            return seconds.checked_mul(1_000).ok_or(Error::Value {
                line,
                value: written,
                what: "duration of under 49 days",
            });
        };
        let milliseconds = number.parse::<u32>().map_err(|_| Error::Value {
            line,
            value: written.clone(),
            what: "duration",
        })?;
        self.at += 1;
        Ok(milliseconds)
    }

    fn duration(&mut self) -> Result<u32, Error> {
        let (written, line) = self.word("a duration")?;
        let refused = || Error::Value {
            line,
            value: written.clone(),
            what: "duration",
        };
        let (number, unit) = match written.char_indices().last() {
            Some((at, unit)) if unit.is_ascii_alphabetic() => (&written[..at], unit),
            _ => (written.as_str(), 's'),
        };
        let unit: u32 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => return Err(refused()),
        };
        number
            .parse::<u32>()
            .ok()
            .and_then(|number| number.checked_mul(unit))
            .ok_or_else(refused)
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
        let rate = self.rate()?;
        self.end_of_statement()?;
        self.closing("the end of the limit")?;
        Ok(Limit {
            name,
            line,
            comment: None,
            rate,
            sized: None,
        })
    }

    /// A rate after `rate`: `[over] <n>/<window> [burst <n> packets]`, of
    /// packets (Q-036), or `[over] <n> <bytes|kbytes|mbytes>/<window>
    /// [burst <n> <unit>]`, of bytes.
    fn rate(&mut self) -> Result<Rate, Error> {
        let over = self.taken_word("over");
        let (mut written, line) = self.word("a rate")?;
        let mut multiple = None;
        // `<n> <unit>/<window>`: a rate in bytes, its unit a word of its own.
        if !written.contains('/') && written.parse::<u64>().is_ok() {
            let (after, _) = self.word("the unit of a rate")?;
            let (unit, window) = after.split_once('/').unwrap_or((after.as_str(), ""));
            multiple = Some(bytes_unit(unit).ok_or_else(|| Error::Value {
                line,
                value: format!("{written} {after}"),
                what: "rate",
            })?);
            written = format!("{written}/{window}");
        }
        let refused = || Error::Value {
            line,
            value: written.clone(),
            what: "rate",
        };
        let (count, window) = written.split_once('/').ok_or_else(refused)?;
        let count = count
            .parse::<u64>()
            .ok()
            .and_then(|count| count.checked_mul(multiple.unwrap_or(1)))
            .ok_or_else(refused)?;
        let per = match window {
            "second" => Per::Second,
            "minute" => Per::Minute,
            "hour" => Per::Hour,
            "day" => Per::Day,
            _ => return Err(refused()),
        };
        let mut burst = None;
        if self.taken_word("burst") {
            let (written, line) = self.word("a burst")?;
            let (unit, _) = self.word("the unit of a burst")?;
            let times = if multiple.is_some() {
                bytes_unit(&unit)
            } else {
                (unit == "packets").then_some(1)
            };
            burst = Some(
                written
                    .parse::<u32>()
                    .ok()
                    .zip(times)
                    .and_then(|(count, times)| count.checked_mul(u32::try_from(times).ok()?))
                    .ok_or_else(|| Error::Value {
                        line,
                        value: format!("{written} {unit}"),
                        what: "burst in the rate's unit",
                    })?,
            );
        }
        Ok(Rate {
            over,
            count,
            unit: if multiple.is_some() {
                Unit::Bytes
            } else {
                Unit::Packets
            },
            per,
            burst,
        })
    }

    /// `chain <name> { ... }`, its keyword taken.
    fn chain(&mut self, line: usize) -> Result<Chain, Error> {
        let (name, _) = self.word("the chain's name")?;
        self.punctuation("{")?;
        let mut chain = Chain {
            name,
            line,
            comment: None,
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
                Some(_) => terms.push(self.term()?),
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
            heading: None,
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
            "synproxy" => Term::Verdict(Verdict::Synproxy(self.synproxy()?)),
            "counter" => Term::Statement(Statement::Counter(if self.taken_word("name") {
                Some(self.quoted("the counter's name")?)
            } else {
                None
            })),
            "log" => Term::Statement(self.log()?),
            "notrack" => Term::Statement(Statement::Notrack),
            "masquerade" => Term::Statement(Statement::Masquerade),
            "limit" => self.limit_term()?,
            "update" => Term::Match(self.update(true)?),
            "add" => Term::Match(self.update(false)?),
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

    /// `synproxy`'s options, its keyword taken: `mss <n> wscale <n>`, then
    /// `timestamp` and `sack-perm` where the proxy answers with them.
    fn synproxy(&mut self) -> Result<Synproxy, Error> {
        let number = |reader: &mut Self, word: &str, what: &'static str, most: u16| {
            reader.keyword(word)?;
            let (written, line) = reader.word(what)?;
            written
                .parse::<u16>()
                .ok()
                .filter(|number| *number <= most)
                .ok_or(Error::Value {
                    line,
                    value: written,
                    what,
                })
        };
        let mss = number(self, "mss", "segment size", u16::MAX)?;
        let window_scale =
            u8::try_from(number(self, "wscale", "window scale up to 14", 14)?).unwrap_or_default();
        let timestamp = self.taken_word("timestamp");
        let selective = self.taken_word("sack-perm");
        Ok(Synproxy {
            mss,
            window_scale,
            timestamp,
            selective,
        })
    }

    /// `log prefix "..." level <level>`, its keyword taken.
    fn log(&mut self) -> Result<Statement, Error> {
        self.keyword("prefix")?;
        let prefix = self.quoted("the log's prefix")?;
        // No level is nftables' own, `warn` (nft(8), LOG STATEMENT).
        if !self.taken_word("level") {
            return Ok(Statement::Log {
                prefix,
                level: Level::Warning,
            });
        }
        let (level, line) = self.word("a level")?;
        let level = match level.as_str() {
            "warn" => Level::Warning,
            "notice" => Level::Notice,
            "info" => Level::Info,
            _ => return Err(unmodelled(line, &format!("level {level}"))),
        };
        Ok(Statement::Log { prefix, level })
    }

    /// `limit rate ...` or `limit name "x"`, its keyword taken.
    fn limit_term(&mut self) -> Result<Term, Error> {
        if self.taken_word("name") {
            return Ok(Term::Match(Match::NamedLimit(
                self.quoted("the limit's name")?,
            )));
        }
        self.keyword("rate")?;
        Ok(Term::Match(Match::Limit(self.rate()?)))
    }

    /// `update @set { key [meter] [counter] }` where `renews`, else `add
    /// @set { ... }`, its keyword taken.
    fn update(&mut self, renews: bool) -> Result<Match, Error> {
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
        let mut prefix = None;
        match key {
            Field::Ipv4Source | Field::Ipv4Destination | Field::HardwareSource => {}
            // An address of IPv6 under a mask, its prefix, as atomos writes
            // it (`and`) and as nftables prints it back (`&`).
            Field::Ipv6Source | Field::Ipv6Destination => {
                if self.taken_word("and") || self.taken(&Kind::Punctuation("&")) {
                    let (mask, line) = self.word("a mask")?;
                    prefix = Some(
                        mask.parse::<Ipv6Addr>()
                            .ok()
                            .map(u128::from)
                            .filter(|mask| mask.leading_ones() + mask.trailing_zeros() == 128)
                            .and_then(|mask| u8::try_from(mask.leading_ones()).ok())
                            .ok_or_else(|| Error::Value {
                                line,
                                value: mask.clone(),
                                what: "mask of leading bits",
                            })?,
                    );
                }
            }
            _ => {
                return Err(Error::Unmodelled {
                    line,
                    what: "a set keyed by that field".to_owned(),
                });
            }
        }
        let port = if self.taken_word(".") {
            Some(self.selector()?)
        } else {
            None
        };
        let meter = if self.taken_word("limit") {
            self.keyword("rate")?;
            Some(Meter::Rate(self.rate()?))
        } else if self.taken_word("ct") {
            self.keyword("count")?;
            self.keyword("over")?;
            let (count, line) = self.word("a count")?;
            Some(Meter::CountOver(count.parse::<u32>().map_err(|_| {
                Error::Value {
                    line,
                    value: count.clone(),
                    what: "count",
                }
            })?))
        } else {
            None
        };
        let counted = self.taken_word("counter");
        self.punctuation("}")?;
        Ok(Match::Update {
            renews,
            set,
            key,
            port,
            prefix,
            meter,
            counted,
        })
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
        // The set is asked for only after two fields: one field's `@set`
        // is read below.
        if let [field, port] = fields.as_slice()
            && let Some(set) = self.set_named()
        {
            return Ok(Match::Member {
                field: *field,
                port: Some(*port),
                negated,
                set,
            });
        }
        if fields.len() > 1 {
            return Ok(Match::Concatenation {
                tuples: self.tuples(&fields)?,
                fields,
                negated,
            });
        }
        let field = fields[0];
        if let Some(set) = self.set_named() {
            return Ok(Match::Member {
                field,
                port: None,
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

    /// `@<name>`, taken where it comes next: the set a field is looked up
    /// in.
    fn set_named(&mut self) -> Option<String> {
        let Some(Token {
            kind: Kind::Word(word),
            ..
        }) = self.peek()
        else {
            return None;
        };
        let set = word.strip_prefix('@')?.to_owned();
        self.at += 1;
        Some(set)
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
            Field::Protocol => make::protocol_number(&written)
                .map(Interval::of)
                .ok_or_else(|| refused("transport protocol"))?,
            Field::Ipv4Source | Field::Ipv4Destination => {
                make::ipv4(&written).ok_or_else(|| refused("IPv4 address"))?
            }
            Field::Ipv6Source | Field::Ipv6Destination => {
                make::ipv6(&written).ok_or_else(|| refused("IPv6 address"))?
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
            Field::IcmpType => make::icmp_type(&written, false)
                .map(Interval::of)
                .ok_or_else(|| refused("ICMP type"))?,
            Field::Icmpv6Type => make::icmp_type(&written, true)
                .map(Interval::of)
                .ok_or_else(|| refused("ICMPv6 type"))?,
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

/// The field a set of `key` holds its elements as, where its elements are
/// written at `line`: none for hardware addresses or pairs of an address
/// and a port, whose elements the value does not model.
fn element_field(key: Key, line: usize) -> Result<Field, Error> {
    match key {
        Key::Ipv4 => Ok(Field::Ipv4Source),
        Key::Ipv6 => Ok(Field::Ipv6Source),
        Key::Interface => Ok(Field::InputInterface),
        Key::Ether => Err(Error::Unmodelled {
            line,
            what: "the elements of a set of hardware addresses".to_owned(),
        }),
        Key::Ipv4AndPort | Key::Ipv6AndPort => Err(Error::Unmodelled {
            line,
            what: "the elements of a set of addresses and ports".to_owned(),
        }),
    }
}

/// How many bytes one of `unit` is, where it is a unit of bytes.
fn bytes_unit(unit: &str) -> Option<u64> {
    match unit {
        "bytes" => Some(1),
        "kbytes" => Some(1_024),
        "mbytes" => Some(1_024 * 1_024),
        _ => None,
    }
}

/// The refusal of `word`, a construct the proof does not model.
fn unmodelled(line: usize, word: &str) -> Error {
    Error::Unmodelled {
        line,
        what: format!("`{word}`"),
    }
}

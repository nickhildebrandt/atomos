// SPDX-License-Identifier: Apache-2.0

//! A graph in one stable form, and read back from it (decision 0159,
//! roadmap M3.108).
//!
//! A graph that is kept -- a build's composition, a plan signed by its
//! digest (Q-358) -- is written once, read later and compared by its bytes,
//! so the form has to be canonical: one graph, one text, however it was
//! handed to the [`crate::Builder`]. It is text, line by line:
//!
//! ```text
//! atomos-graph
//! nodes <n>
//! <needed>\t<node>          n lines, in the nodes' own order
//! reasons <r>
//! <reason>                  r lines, in the reasons' own order, each used
//! edges <m>
//! <from>\t<relation>\t<to>\t<reason>   m lines, by start, end and relation
//! ```
//!
//! - **Interned and sorted.** A node or a reason is written once, in its
//!   own order, and an edge names each by its rank; a reason drawn for many
//!   edges -- "dpkg lists it" for every file of a package -- costs a line,
//!   not a line per edge. `needed` is what a group needs of its members, `0`
//!   for a node that is no group.
//! - **The relations by their words** ([`Relation::word`]), never by a
//!   position in an enum that a later relation would shift.
//! - **Counted.** Each section says how many lines it holds, so that a
//!   record cut short at a line's end is refused, not read as a smaller
//!   graph.
//! - **Escaped.** A node's or a reason's text writes a backslash, a tab and
//!   a line feed as `\\`, `\t` and `\n`, and nothing else is escaped, so a
//!   text has one spelling.
//!
//! [`Graph::read`] accepts exactly what [`Graph::canonical`] writes: the
//! sections in their order, the numbers in decimal without a leading zero,
//! each node and reason in its own canonical spelling ([`Canonical`]),
//! nodes, reasons and edges strictly ascending, and every reason used. So
//! whatever it accepts, written again, is the same bytes, and the digest a
//! caller takes of them -- through the one cryptography crate, which this
//! leaf does not link -- names one graph.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use crate::graph::{Builder, Graph};
use crate::relation::{Relation, Strength};

/// The first line of every graph's canonical form: what it is, by its name
/// alone -- no number of a form, as none is written before 1.0 (Q-535).
const HEADER: &str = "atomos-graph";

/// Every relation, in the order of its enum: what [`Relation::from_str`]
/// looks a word up in.
const RELATIONS: [Relation; 13] = [
    Relation::Requires(Strength::Hard),
    Relation::Requires(Strength::Soft),
    Relation::OrderedAfter,
    Relation::Uses,
    Relation::RunsOn,
    Relation::LocatedAt,
    Relation::PoweredBy,
    Relation::UplinkedVia,
    Relation::HasMember,
    Relation::Contains,
    Relation::BuiltFrom,
    Relation::Reads,
    Relation::Observes,
];

/// A node or a reason as the canonical form writes it, and reads it back.
///
/// Its text is its one spelling: [`Canonical::read`] of a value's
/// [`Canonical::canonical`] gives the value again, and a text that reads
/// as a value whose canonical text is another -- a leading zero, a second
/// spelling of one name -- is refused by [`Graph::read`], so that what it
/// accepts is written back to the same bytes.
pub trait Canonical: Sized {
    /// Why a text is no value of the type.
    type Malformed: std::error::Error + Send + Sync + 'static;

    /// The value's one text. Any characters; the form escapes what it must.
    fn canonical(&self) -> String;

    /// The value a text spells.
    ///
    /// # Errors
    ///
    /// [`Canonical::Malformed`] for a text that spells no value.
    fn read(text: &str) -> Result<Self, Self::Malformed>;
}

impl Canonical for String {
    type Malformed = std::convert::Infallible;

    fn canonical(&self) -> String {
        self.clone()
    }

    fn read(text: &str) -> Result<Self, Self::Malformed> {
        Ok(text.to_owned())
    }
}

atomos_error::error! {
    /// A word that names no relation.
    #[error("\"{word}\" names no relation")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoRelation {
        /// The word.
        pub word: String,
    }
}

impl Relation {
    /// The word a file writes the relation with: [`Relation::from_str`]
    /// reads it back.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Requires(Strength::Hard) => "requires",
            Self::Requires(Strength::Soft) => "wants",
            Self::OrderedAfter => "ordered-after",
            Self::Uses => "uses",
            Self::RunsOn => "runs-on",
            Self::LocatedAt => "located-at",
            Self::PoweredBy => "powered-by",
            Self::UplinkedVia => "uplinked-via",
            Self::HasMember => "has-member",
            Self::Contains => "contains",
            Self::BuiltFrom => "built-from",
            Self::Reads => "reads",
            Self::Observes => "observes",
        }
    }
}

impl FromStr for Relation {
    type Err = NoRelation;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        RELATIONS
            .into_iter()
            .find(|relation| relation.word() == word)
            .ok_or_else(|| NoRelation {
                word: word.to_owned(),
            })
    }
}

atomos_error::error! {
    /// Why a text is no graph's canonical form. Each that a line shows says
    /// that line, from 1; a reason no edge uses and a graph the builder
    /// refuses are the whole text's.
    #[derive(Debug)]
    pub enum Malformed {
        /// A first line that is not the form's name.
        #[error("line 1: {HEADER:?} was expected")]
        Name,

        /// A line that is not the one the form has there.
        #[error("line {line}: {expected} was expected")]
        Line {
            /// Where.
            line: usize,
            /// What the form has there.
            expected: &'static str,
        },

        /// A text that does not end where the form does, or ends early.
        #[error("line {line}: the text {how}")]
        Length {
            /// Where.
            line: usize,
            /// "ends before its last section", or "goes on after its last
            /// line".
            how: &'static str,
        },

        /// A count, a rank or a need that is not a number in its one spelling.
        #[error("line {line}: \"{text}\" is no number in decimal without a leading zero")]
        Number {
            /// Where.
            line: usize,
            /// The text.
            text: String,
        },

        /// An escape the form does not write.
        #[error("line {line}: \"{text}\" holds an escape other than \\\\, \\t and \\n")]
        Escape {
            /// Where.
            line: usize,
            /// The field, as written.
            text: String,
        },

        /// A node's or a reason's text that its type does not read.
        #[error("line {line}: \"{text}\" is no {what}")]
        Value {
            /// Where.
            line: usize,
            /// "node" or "reason".
            what: &'static str,
            /// The text, unescaped.
            text: String,
            /// Why its type refuses it.
            #[source]
            cause: Box<dyn std::error::Error + Send + Sync>,
        },

        /// A node's or a reason's text that reads, but is not the value's own
        /// spelling.
        #[error("line {line}: \"{text}\" is spelled \"{canonical}\" in the canonical form")]
        Spelling {
            /// Where.
            line: usize,
            /// The text, unescaped.
            text: String,
            /// The value's own spelling.
            canonical: String,
        },

        /// A relation's word the form does not know.
        #[error("line {line}: the relation cannot be read")]
        Relation {
            /// Where.
            line: usize,
            /// The word.
            #[source]
            cause: NoRelation,
        },

        /// A rank past the end of its table.
        #[error("line {line}: {what} {rank} is past the {count} the text holds")]
        Rank {
            /// Where.
            line: usize,
            /// "node" or "reason".
            what: &'static str,
            /// The rank.
            rank: usize,
            /// How many there are.
            count: usize,
        },

        /// A node, a reason or an edge not after the one before it.
        #[error("line {line}: the {what} is not after the one before it")]
        Order {
            /// Where.
            line: usize,
            /// "node", "reason" or "edge".
            what: &'static str,
        },

        /// A reason no edge is drawn for.
        #[error("reason {rank} is drawn for no edge")]
        Unused {
            /// Its rank.
            rank: usize,
        },

        /// A text in the form whose graph the builder refuses: a member of a
        /// node that is no group, a group that needs more than it has.
        #[error("the text is no graph")]
        Refused {
            /// The builder's refusal.
            #[source]
            cause: Box<dyn std::error::Error + Send + Sync>,
        },
    }
}

/// A text with a backslash, a tab and a line feed escaped.
fn escaped(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => written.push_str("\\\\"),
            '\t' => written.push_str("\\t"),
            '\n' => written.push_str("\\n"),
            other => written.push(other),
        }
    }
    written
}

/// A field's text, its escapes undone; `None` for an escape the form does
/// not write.
fn unescaped(field: &str) -> Option<String> {
    let mut text = String::with_capacity(field.len());
    let mut characters = field.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            text.push(match characters.next() {
                Some('\\') => '\\',
                Some('t') => '\t',
                Some('n') => '\n',
                _ => return None,
            });
        } else {
            text.push(character);
        }
    }
    Some(text)
}

impl<N: Canonical, E: Canonical + Ord> Graph<N, E> {
    /// The graph's canonical form: the same text for the same graph,
    /// however it was handed to the builder (the module's documentation
    /// says the form).
    #[must_use]
    pub fn canonical(&self) -> String {
        // The distinct reasons in their own order, and each edge's by its
        // rank among them.
        let mut order: Vec<usize> = (0..self.reasons().len()).collect();
        order.sort_by(|&one, &other| self.reasons()[one].cmp(&self.reasons()[other]));
        let mut rank = vec![0; self.reasons().len()];
        let mut reasons: Vec<&E> = Vec::new();
        for at in order {
            if reasons.last() != Some(&&self.reasons()[at]) {
                reasons.push(&self.reasons()[at]);
            }
            rank[at] = reasons.len() - 1;
        }

        // Writing to a String cannot fail.
        let mut text = String::new();
        let _ = writeln!(text, "{HEADER}");
        let _ = writeln!(text, "nodes {}", self.values().len());
        for (node, needed) in self.values().iter().zip(self.thresholds()) {
            let _ = writeln!(text, "{needed}\t{}", escaped(&node.canonical()));
        }
        let _ = writeln!(text, "reasons {}", reasons.len());
        for reason in reasons {
            let _ = writeln!(text, "{}", escaped(&reason.canonical()));
        }
        let _ = writeln!(text, "edges {}", self.edges().len());
        for (edge, rank) in self.edges().iter().zip(rank) {
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{rank}",
                edge.from,
                edge.relation.word(),
                edge.to,
            );
        }
        text
    }
}

/// The lines of a text, each with its number from 1.
struct Lines<'t> {
    lines: std::iter::Enumerate<std::str::SplitTerminator<'t, char>>,
    /// The number of the last line taken.
    line: usize,
}

impl<'t> Lines<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            lines: text.split_terminator('\n').enumerate(),
            line: 0,
        }
    }

    /// The next line.
    fn next(&mut self) -> Result<&'t str, Malformed> {
        let (at, line) = self.lines.next().ok_or(Malformed::Length {
            line: self.line + 1,
            how: "ends before its last section",
        })?;
        self.line = at + 1;
        Ok(line)
    }

    /// The next line, `<word> <count>`: the count.
    fn section(&mut self, word: &'static str, expected: &'static str) -> Result<usize, Malformed> {
        let line = self.next()?;
        let count = line
            .strip_prefix(word)
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(Malformed::Line {
                line: self.line,
                expected,
            })?;
        number(self.line, count)
    }

    /// The next line's tab-separated fields, exactly `N` of them.
    fn fields<const N: usize>(
        &mut self,
        expected: &'static str,
    ) -> Result<[&'t str; N], Malformed> {
        let line = self.next()?;
        let mut fields = [""; N];
        let mut parts = line.split('\t');
        for field in &mut fields {
            *field = parts.next().ok_or(Malformed::Line {
                line: self.line,
                expected,
            })?;
        }
        if parts.next().is_some() {
            return Err(Malformed::Line {
                line: self.line,
                expected,
            });
        }
        Ok(fields)
    }
}

/// A number in decimal without a leading zero.
fn number(line: usize, text: &str) -> Result<usize, Malformed> {
    let malformed = || Malformed::Number {
        line,
        text: text.to_owned(),
    };
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(malformed());
    }
    text.parse().map_err(|_| malformed())
}

/// A rank below `count`.
fn ranked(line: usize, what: &'static str, text: &str, count: usize) -> Result<usize, Malformed> {
    let rank = number(line, text)?;
    if rank < count {
        Ok(rank)
    } else {
        Err(Malformed::Rank {
            line,
            what,
            rank,
            count,
        })
    }
}

/// A node or a reason from its field: unescaped, read by its type, and in
/// its own spelling.
fn value<T: Canonical>(line: usize, what: &'static str, field: &str) -> Result<T, Malformed> {
    let text = unescaped(field).ok_or_else(|| Malformed::Escape {
        line,
        text: field.to_owned(),
    })?;
    let value = T::read(&text).map_err(|cause| Malformed::Value {
        line,
        what,
        text: text.clone(),
        cause: Box::new(cause),
    })?;
    let canonical = value.canonical();
    if canonical == text {
        Ok(value)
    } else {
        Err(Malformed::Spelling {
            line,
            text,
            canonical,
        })
    }
}

impl<N, E> Graph<N, E>
where
    N: Canonical + Ord + Clone + fmt::Debug + fmt::Display + Send + Sync + 'static,
    E: Canonical + Ord + Clone,
{
    /// The graph a canonical form holds.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a text that is not exactly what
    /// [`Graph::canonical`] writes for some graph, at the first line where
    /// it stops being one.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut lines = Lines::new(text);
        if lines.next()? != HEADER {
            return Err(Malformed::Name);
        }

        let mut builder: Builder<N, E> = Builder::new();
        let mut nodes: Vec<N> = Vec::new();
        for _ in 0..lines.section("nodes", "\"nodes <count>\"")? {
            let [needed, node] = lines.fields("\"<needed>\\t<node>\"")?;
            let needed = number(lines.line, needed)?;
            let node: N = value(lines.line, "node", node)?;
            if nodes.last().is_some_and(|before| *before >= node) {
                return Err(Malformed::Order {
                    line: lines.line,
                    what: "node",
                });
            }
            if needed == 0 {
                builder.node(node.clone());
            } else {
                builder.group(node.clone(), needed);
            }
            nodes.push(node);
        }

        let mut reasons: Vec<E> = Vec::new();
        for _ in 0..lines.section("reasons", "\"reasons <count>\"")? {
            let [reason] = lines.fields("\"<reason>\"")?;
            let reason: E = value(lines.line, "reason", reason)?;
            if reasons.last().is_some_and(|before| *before >= reason) {
                return Err(Malformed::Order {
                    line: lines.line,
                    what: "reason",
                });
            }
            reasons.push(reason);
        }

        let mut used = vec![false; reasons.len()];
        let mut before: Option<(usize, usize, Relation)> = None;
        for _ in 0..lines.section("edges", "\"edges <count>\"")? {
            let [from, relation, to, reason] =
                lines.fields("\"<from>\\t<relation>\\t<to>\\t<reason>\"")?;
            let line = lines.line;
            let from = ranked(line, "node", from, nodes.len())?;
            let relation: Relation = relation
                .parse()
                .map_err(|cause| Malformed::Relation { line, cause })?;
            let to = ranked(line, "node", to, nodes.len())?;
            let reason = ranked(line, "reason", reason, reasons.len())?;
            // The graph keeps its edges by start, end and relation.
            let edge = (from, to, relation);
            if before.is_some_and(|before| before >= edge) {
                return Err(Malformed::Order { line, what: "edge" });
            }
            before = Some(edge);
            used[reason] = true;
            builder.edge(
                nodes[from].clone(),
                relation,
                nodes[to].clone(),
                reasons[reason].clone(),
            );
        }

        if lines.lines.next().is_some() {
            return Err(Malformed::Length {
                line: lines.line + 1,
                how: "goes on after its last line",
            });
        }
        if !text.ends_with('\n') {
            return Err(Malformed::Length {
                line: lines.line,
                how: "ends before its last line feed",
            });
        }
        if let Some(rank) = used.iter().position(|&used| !used) {
            return Err(Malformed::Unused { rank });
        }
        builder.build().map_err(|cause| Malformed::Refused {
            cause: Box::new(cause),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Canonical, Malformed, NoRelation, RELATIONS, escaped, unescaped};
    use crate::graph::{Builder, Graph};
    use crate::relation::{Relation, Strength};

    /// A graph of every kind of line: a group and its members, two edges
    /// drawn for one reason, and texts the form escapes.
    fn sample() -> Graph<String, String> {
        let mut builder = Builder::new();
        builder
            .group("tls".to_owned(), 1)
            .node("openssl".to_owned())
            .node("gnutls".to_owned())
            .node("a\tb\\c\nd".to_owned())
            .edge(
                "tls".to_owned(),
                Relation::HasMember,
                "openssl".to_owned(),
                "Provides".to_owned(),
            )
            .edge(
                "tls".to_owned(),
                Relation::HasMember,
                "gnutls".to_owned(),
                "Provides".to_owned(),
            )
            .edge(
                "a\tb\\c\nd".to_owned(),
                Relation::Requires(Strength::Hard),
                "tls".to_owned(),
                String::new(),
            );
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The canonical form of [`sample`], written out by hand from the
    /// module's documentation: the oracle the writer is held to.
    const SAMPLE: &str = "atomos-graph\n\
                          nodes 4\n\
                          0\ta\\tb\\\\c\\nd\n\
                          0\tgnutls\n\
                          0\topenssl\n\
                          1\ttls\n\
                          reasons 2\n\
                          \n\
                          Provides\n\
                          edges 3\n\
                          0\trequires\t3\t0\n\
                          3\thas-member\t1\t1\n\
                          3\thas-member\t2\t1\n";

    fn read(text: &str) -> Result<Graph<String, String>, Malformed> {
        Graph::read(text)
    }

    /// The refusal of a text, said whole.
    fn refusal(text: &str) -> String {
        match read(text) {
            Ok(graph) => panic!("read as a graph of {} node(s)", graph.len()),
            Err(error) => atomos_error::said(&error),
        }
    }

    #[test]
    fn a_graph_is_written_in_the_form_its_documentation_gives() {
        assert_eq!(sample().canonical(), SAMPLE);
    }

    #[test]
    fn the_form_read_back_is_the_same_graph_and_the_same_bytes() {
        let graph = read(SAMPLE).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(graph.canonical(), SAMPLE);
        let names: Vec<&str> = graph.nodes().map(|node| graph[node].as_str()).collect();
        assert_eq!(names, ["a\tb\\c\nd", "gnutls", "openssl", "tls"]);
        let tls = graph.node(&"tls".to_owned()).expect("tls is a node");
        assert_eq!(graph.needed(tls), Some(1));
    }

    #[test]
    fn an_empty_graph_has_its_three_sections_and_nothing_in_them() {
        let graph: Graph<String, String> = Builder::new()
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = graph.canonical();
        assert_eq!(text, "atomos-graph\nnodes 0\nreasons 0\nedges 0\n");
        assert!(read(&text).is_ok_and(|graph| graph.is_empty()));
    }

    #[test]
    fn every_relation_has_a_word_that_reads_back_as_it() {
        let words: Vec<&str> = RELATIONS.iter().map(|relation| relation.word()).collect();
        assert_eq!(
            words,
            [
                "requires",
                "wants",
                "ordered-after",
                "uses",
                "runs-on",
                "located-at",
                "powered-by",
                "uplinked-via",
                "has-member",
                "contains",
                "built-from",
                "reads",
                "observes"
            ]
        );
        for relation in RELATIONS {
            assert_eq!(relation.word().parse::<Relation>(), Ok(relation));
        }
        assert_eq!(
            "needs".parse::<Relation>(),
            Err(NoRelation {
                word: "needs".to_owned()
            })
        );
    }

    #[test]
    fn escaping_is_undone_and_an_unknown_escape_is_none() {
        // Boundary: each escaped character alone, at either end, and the
        // backslash before what the form never escapes.
        for text in ["\\", "\t", "\n", "\\t", "a\\", "\nb", ""] {
            assert_eq!(unescaped(&escaped(text)).as_deref(), Some(text));
        }
        assert_eq!(unescaped("\\r"), None);
        assert_eq!(unescaped("a\\"), None);
    }

    #[test]
    fn a_string_is_its_own_canonical_text() {
        assert_eq!(
            String::read("x").map(|text| text.canonical()),
            Ok("x".to_owned())
        );
    }

    /// One breaker for each way a text stops being the form, each said at
    /// its line.
    #[test]
    fn every_departure_from_the_form_is_refused_at_its_line() {
        let cases: [(String, &str); 20] = [
            (
                String::new(),
                "line 1: the text ends before its last section",
            ),
            (
                SAMPLE.replace("atomos-graph\n", "atomos-graphs\n"),
                "line 1: \"atomos-graph\" was expected",
            ),
            (
                SAMPLE.replace("nodes 4", "nodes4"),
                "line 2: \"nodes <count>\" was expected",
            ),
            (
                SAMPLE.replace("nodes 4", "nodes 04"),
                "line 2: \"04\" is no number in decimal without a leading zero",
            ),
            (
                SAMPLE.replace("nodes 4", "nodes +4"),
                "line 2: \"+4\" is no number in decimal without a leading zero",
            ),
            (
                SAMPLE.replace("nodes 4", "nodes 99999999999999999999999"),
                "line 2: \"99999999999999999999999\" is no number in decimal without a leading zero",
            ),
            (
                SAMPLE.replace("0\tgnutls\n", "0\tgnutls\textra\n"),
                "line 4: \"<needed>\\t<node>\" was expected",
            ),
            (
                SAMPLE.replace("0\tgnutls\n", "gnutls\n"),
                "line 4: \"<needed>\\t<node>\" was expected",
            ),
            (
                SAMPLE.replace("0\tgnutls\n", "0\tgnu\\rtls\n"),
                "line 4: \"gnu\\rtls\" holds an escape other than \\\\, \\t and \\n",
            ),
            (
                SAMPLE.replace("0\tgnutls\n0\topenssl\n", "0\topenssl\n0\tgnutls\n"),
                "line 5: the node is not after the one before it",
            ),
            (
                SAMPLE
                    .replace("\nProvides\n", "\nProvides\n\n")
                    .replace("reasons 2", "reasons 3"),
                "line 10: the reason is not after the one before it",
            ),
            (
                SAMPLE.replace("0\trequires\t3\t0", "0\tneeds\t3\t0"),
                "line 11: the relation cannot be read: \"needs\" names no relation",
            ),
            (
                SAMPLE.replace("0\trequires\t3\t0", "0\trequires\t4\t0"),
                "line 11: node 4 is past the 4 the text holds",
            ),
            (
                SAMPLE.replace("0\trequires\t3\t0", "0\trequires\t3\t2"),
                "line 11: reason 2 is past the 2 the text holds",
            ),
            (
                SAMPLE.replace(
                    "3\thas-member\t1\t1\n3\thas-member\t2\t1\n",
                    "3\thas-member\t2\t1\n3\thas-member\t1\t1\n",
                ),
                "line 13: the edge is not after the one before it",
            ),
            (
                SAMPLE.replace("edges 3", "edges 4"),
                "line 14: the text ends before its last section",
            ),
            (
                format!("{SAMPLE}\n"),
                "line 14: the text goes on after its last line",
            ),
            (
                SAMPLE.trim_end_matches('\n').to_owned(),
                "line 13: the text ends before its last line feed",
            ),
            (
                SAMPLE.replace("0\trequires\t3\t0", "0\trequires\t3\t1"),
                "reason 0 is drawn for no edge",
            ),
            (
                SAMPLE.replace("1\ttls", "3\ttls"),
                "the text is no graph: the group tls needs 3 of its 2 member(s): a group needs at \
                 least one, and no more than it has",
            ),
        ];
        for (text, said) in cases {
            assert_eq!(refusal(&text), said, "for {text:?}");
        }
    }

    /// A node type whose text has two spellings: a number, read with or
    /// without a leading zero.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Number(u8);

    impl std::fmt::Display for Number {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "{}", self.0)
        }
    }

    impl Canonical for Number {
        type Malformed = std::num::ParseIntError;

        fn canonical(&self) -> String {
            self.0.to_string()
        }

        fn read(text: &str) -> Result<Self, Self::Malformed> {
            text.parse().map(Number)
        }
    }

    #[test]
    fn a_value_its_type_refuses_or_spells_otherwise_is_refused() {
        let text = "atomos-graph\nnodes 1\n0\t07\nreasons 0\nedges 0\n";
        let refused = Graph::<Number, String>::read(text).expect_err("07 is spelled 7");
        assert_eq!(
            atomos_error::said(&refused),
            "line 3: \"07\" is spelled \"7\" in the canonical form"
        );
        let text = "atomos-graph\nnodes 1\n0\tseven\nreasons 0\nedges 0\n";
        let refused = Graph::<Number, String>::read(text).expect_err("seven is no number");
        assert_eq!(
            atomos_error::said(&refused),
            "line 3: \"seven\" is no node: invalid digit found in string"
        );
        let text = "atomos-graph\nnodes 1\n0\t7\nreasons 0\nedges 0\n";
        let graph = Graph::<Number, String>::read(text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(graph.canonical(), text);
        let names: Vec<String> = graph.nodes().map(|node| graph[node].to_string()).collect();
        assert_eq!(names, ["7"]);
    }
}

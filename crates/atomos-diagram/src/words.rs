// SPDX-License-Identifier: Apache-2.0

//! The diagram in words: what a screen reader reads of a figure (decision
//! 0087 as Q-502 amends it; WCAG 2.2, success criterion 1.1.1), made from
//! the drawing's own model, so it cannot say anything else.
//!
//! The grammar of a figure of nodes, clusters and lines -- the manual's
//! (`atomos-manual-build`'s `diagrams`), so that a figure says itself
//! alike wherever it stands: each cluster with what is in it, in
//! parentheses; each line from the element at its start to the one at its
//! end, an arrow where it points one way, with what it says in
//! parentheses; each node no line meets. Each element is named by its
//! words -- a node's title and detail, a cluster's heading, a line's labels
//! -- and what the house style colours it by is said after it, where its
//! words do not say so already. Each is a sentence.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::drawing::{Drawing, ElementId, Head, Meaning};
use crate::text::Text;

/// The diagram in words: a sentence a line, in the drawing's order.
#[must_use]
pub fn of(drawing: &Drawing) -> Vec<String> {
    let mut words = Vec::new();
    for cluster in drawing.clusters() {
        let within: Vec<String> = cluster
            .members
            .iter()
            .map(|member| named(drawing, member))
            .collect();
        let name = named(drawing, &cluster.id);
        words.push(if within.is_empty() {
            name
        } else {
            format!("{name} ({})", within.join("; "))
        });
    }
    let mut met: BTreeSet<&ElementId> = BTreeSet::new();
    for line in drawing.lines() {
        met.extend(line.ends());
        if line.from.element.is_none() && line.to.element.is_none() {
            words.push(named(drawing, &line.id));
            continue;
        }
        let end = |end: &Option<ElementId>| {
            end.as_ref()
                .map_or_else(|| "the open".to_owned(), |id| named(drawing, id))
        };
        let between = match (line.from.head, line.to.head) {
            (Head::Plain, Head::Arrow) => "\u{2192}",
            (Head::Arrow, Head::Plain) => "\u{2190}",
            (Head::Arrow, Head::Arrow) => "\u{2194}",
            (Head::Plain, Head::Plain) => "\u{2013}",
        };
        let (label, marks) = parts(drawing, &line.id);
        let mut said = format!(
            "{} {between} {}",
            end(&line.from.element),
            end(&line.to.element)
        );
        for part in label.into_iter().chain(marks) {
            let _ = write!(said, " ({part})");
        }
        words.push(said);
    }
    for node in drawing
        .nodes()
        .iter()
        .filter(|node| !met.contains(&node.id))
    {
        words.push(named(drawing, &node.id));
    }
    words
}

/// The diagram in words as one text: [`of`]'s sentences, each ended by a
/// full stop where it has no end of its own, joined by spaces.
#[must_use]
pub fn description(drawing: &Drawing) -> String {
    of(drawing)
        .iter()
        .map(|sentence| {
            if sentence.ends_with(['.', '?', '!']) {
                sentence.clone()
            } else {
                format!("{sentence}.")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The words of the element `id`: its own words, or its id where it has
/// none, then what its meanings say that its words do not.
fn named(drawing: &Drawing, id: &ElementId) -> String {
    let (words, marks) = parts(drawing, id);
    let mut named = words.unwrap_or_else(|| id.word().to_owned());
    if let Some(marks) = marks {
        let _ = write!(named, " ({marks})");
    }
    named
}

/// The element `id`'s own words -- a node's lines, a cluster's heading, a
/// line's labels, joined by commas; `None` where it has none, or the
/// drawing has no such element -- and what its meanings say that its
/// words do not, joined by commas.
fn parts(drawing: &Drawing, id: &ElementId) -> (Option<String>, Option<String>) {
    let (texts, meanings): (Vec<&str>, Option<&BTreeSet<Meaning>>) =
        if let Some(node) = drawing.nodes().iter().find(|node| node.id == *id) {
            (
                node.texts.iter().map(Text::content).collect(),
                Some(&node.meanings),
            )
        } else if let Some(cluster) = drawing.clusters().iter().find(|cluster| cluster.id == *id) {
            (vec![cluster.heading.content()], Some(&cluster.meanings))
        } else if let Some(line) = drawing.lines().iter().find(|line| line.id == *id) {
            (
                line.labels.iter().map(Text::content).collect(),
                Some(&line.meanings),
            )
        } else {
            (Vec::new(), None)
        };
    // An empty text says nothing: an element of none is named by its id.
    let texts: Vec<&str> = texts.into_iter().filter(|text| !text.is_empty()).collect();
    let words = (!texts.is_empty()).then(|| texts.join(", "));
    let lowered = words.as_deref().unwrap_or_default().to_lowercase();
    let said: Vec<&str> = meanings
        .into_iter()
        .flatten()
        .map(|meaning| meaning.in_words())
        .filter(|said| !says(&lowered, said))
        .collect();
    (words, (!said.is_empty()).then(|| said.join(", ")))
}

/// Whether `words` say `phrase` as words of their own: not inside a
/// longer word, as "a check" is not said by "a checkpoint".
fn says(words: &str, phrase: &str) -> bool {
    words.match_indices(phrase).any(|(start, _)| {
        let before = words.get(..start).and_then(|head| head.chars().next_back());
        let after = words
            .get(start + phrase.len()..)
            .and_then(|tail| tail.chars().next());
        [before, after]
            .iter()
            .all(|beside| beside.is_none_or(|character| !character.is_alphanumeric()))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{description, of, says};
    use crate::drawing::{
        Block, Cluster, Drawing, ElementId, End, Head, Kind, Line, Meaning, Node,
    };
    use crate::geometry::{Length, Point, Rectangle};
    use crate::text::{Role, Setting, Style, Text};

    fn id(id: &str) -> ElementId {
        ElementId::new(id).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
    }

    fn line(name: &str, from: Option<&str>, to: Option<&str>, heads: (Head, Head)) -> Line {
        let end = |element: Option<&str>, head| End {
            element: element.map(id),
            head,
        };
        Line {
            id: id(name),
            kind: Kind::Edge,
            meanings: BTreeSet::new(),
            corners: vec![
                Point::default(),
                Point::new(Length::whole(10), Length::ZERO),
            ],
            radius: Length::ZERO,
            from: end(from, heads.0),
            to: end(to, heads.1),
            labels: Vec::new(),
            jumps: false,
            link: None,
        }
    }

    /// Verifies: REQ-DIAGRAM-30. Technique: partition. Oracle: specification.
    #[test]
    fn each_way_a_line_points_is_said_and_an_element_without_words_by_its_id() {
        let mut drawing = Drawing::new(id("figure"), id("caption"), Length::whole(1000));
        let block = Block::new(("Refused request", Setting::Prose), &[])
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let mut refused = Node::fitted(id("refused"), &block, Point::default());
        // Its words say what its meaning colours: said once.
        refused.meanings.insert(Meaning::Refused);
        refused.meanings.insert(Meaning::Check);
        let lone = Node::fitted(
            id("lone"),
            &block,
            Point::new(Length::whole(300), Length::ZERO),
        );
        for node in [refused, lone] {
            drawing
                .add_node(node)
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        for (name, heads) in [
            ("forth", (Head::Plain, Head::Arrow)),
            ("back", (Head::Arrow, Head::Plain)),
            ("both", (Head::Arrow, Head::Arrow)),
            ("neither", (Head::Plain, Head::Plain)),
        ] {
            let edge = line(name, Some("refused"), Some("ghost"), heads);
            drawing
                .add_line(edge)
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        let mut free = line("free-line", None, None, (Head::Plain, Head::Plain));
        free.meanings.insert(Meaning::Planned);
        drawing
            .add_line(free)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        assert_eq!(
            of(&drawing),
            [
                "Refused request (a check) \u{2192} ghost",
                "Refused request (a check) \u{2190} ghost",
                "Refused request (a check) \u{2194} ghost",
                "Refused request (a check) \u{2013} ghost",
                "free-line (planned)",
                "Refused request",
            ]
        );
        assert!(description(&drawing).ends_with("free-line (planned). Refused request."));
    }

    /// Verifies: REQ-DIAGRAM-30. Technique: boundary. Oracle: specification.
    #[test]
    fn a_meaning_is_said_unless_said_as_words_and_an_empty_cluster_by_its_name() {
        let mut drawing = Drawing::new(id("figure"), id("caption"), Length::whole(1000));
        // A cluster with a heading, and one whose heading says nothing.
        for (name, words) in [("site", "Site"), ("yard", "")] {
            let heading = Text::at_corner(
                words,
                Style::new(Role::Heading, Setting::Prose),
                Point::default(),
            )
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
            drawing
                .add_cluster(Cluster {
                    id: id(name),
                    meanings: BTreeSet::new(),
                    rectangle: Rectangle::new(
                        Point::default(),
                        Length::whole(100),
                        Length::whole(50),
                    ),
                    heading,
                    members: Vec::new(),
                    link: None,
                })
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        for (name, title) in [
            ("within", "Run a checkpoint"),
            ("said", "A check, signed"),
            ("asked", "A check?"),
        ] {
            let block = Block::new((title, Setting::Prose), &[])
                .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
            let mut node = Node::fitted(id(name), &block, Point::default());
            node.meanings.insert(Meaning::Check);
            drawing
                .add_node(node)
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        assert_eq!(
            of(&drawing),
            [
                "Site",
                "yard",
                "Run a checkpoint (a check)",
                "A check, signed",
                "A check?"
            ]
        );
        assert!(says("a check.", "a check") && !says("a checkpoint", "a check"));
        // A sentence ended by its own mark keeps it, alone.
        assert!(description(&drawing).ends_with("A check, signed. A check?"));
    }
}

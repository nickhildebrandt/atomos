// SPDX-License-Identifier: Apache-2.0

//! The canonical form held to its two laws over any graph (roadmap M3.108,
//! §7): one text for one graph, whatever order it was handed over in, which
//! reads back as the same graph; and whatever the reader accepts -- any
//! text, a written form with a character changed among them -- is written
//! back as exactly the bytes it read, so that a digest of the bytes names
//! one graph.

use atomos_graph::{Builder, Graph, Relation, Strength};
use proptest::prelude::{Just, Strategy, any, prop, prop_assert_eq, prop_oneof, proptest};

/// Every relation, so that a drawn index names one.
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

/// Texts a node or a reason may be: plain ones, the empty one, and each
/// character the form escapes, alone and among others.
const TEXTS: [&str; 8] = ["a", "b", "", "\t", "\n", "\\", "x\\ty", "z\nz"];

/// A graph as lists of texts: nodes, groups with their counts, and edges
/// each with a reason, valid input to the builder.
type Lists = (
    Vec<String>,
    Vec<(String, usize)>,
    Vec<(String, Relation, String, String)>,
);

/// Up to eight nodes, groups needing one to all of their members, up to
/// sixteen edges of any relation with any reason; and the same lists in
/// another order.
fn lists() -> impl Strategy<Value = (Lists, Lists)> {
    (
        prop::collection::btree_set(0..TEXTS.len(), 1..=TEXTS.len()),
        prop::collection::vec(
            (
                0..TEXTS.len(),
                0..RELATIONS.len(),
                0..TEXTS.len(),
                0..TEXTS.len(),
            ),
            0..=16,
        ),
        prop::collection::vec(any::<usize>(), TEXTS.len()),
    )
        .prop_map(|(nodes, drawn, choices)| {
            let nodes: Vec<usize> = nodes.into_iter().collect();
            let node = |at: usize| TEXTS[nodes[at % nodes.len()]].to_owned();
            let mut edges: Vec<(String, Relation, String, String)> = drawn
                .into_iter()
                .map(|(from, relation, to, reason)| {
                    (
                        node(from),
                        RELATIONS[relation],
                        node(to),
                        TEXTS[reason].to_owned(),
                    )
                })
                .collect();
            edges.sort();
            let groups: Vec<(String, usize)> = nodes
                .iter()
                .enumerate()
                .filter_map(|(at, &text)| {
                    let mut members: Vec<&String> = edges
                        .iter()
                        .filter(|edge| edge.0 == TEXTS[text] && edge.1 == Relation::HasMember)
                        .map(|edge| &edge.2)
                        .collect();
                    members.dedup();
                    (!members.is_empty())
                        .then(|| (TEXTS[text].to_owned(), 1 + choices[at] % members.len()))
                })
                .collect();
            let nodes: Vec<String> = nodes.iter().map(|&at| TEXTS[at].to_owned()).collect();
            (nodes, groups, edges)
        })
        .prop_flat_map(|(nodes, groups, edges)| {
            (
                Just((nodes.clone(), groups.clone(), edges.clone())),
                (
                    Just(nodes).prop_shuffle(),
                    Just(groups).prop_shuffle(),
                    Just(edges).prop_shuffle(),
                ),
            )
        })
}

/// The graph the lists make.
fn graph((nodes, groups, edges): &Lists) -> Graph<String, String> {
    let mut builder = Builder::new();
    for node in nodes {
        builder.node(node.clone());
    }
    for (group, needed) in groups {
        builder.group(group.clone(), *needed);
    }
    for (from, relation, to, reason) in edges {
        builder.edge(from.clone(), *relation, to.clone(), reason.clone());
    }
    builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_graph_has_one_text_whatever_order_it_came_in_and_reads_back_as_itself(
        (given, other) in lists()
    ) {
        let (one, two) = (graph(&given), graph(&other));
        let text = one.canonical();
        prop_assert_eq!(&text, &two.canonical());
        let read = Graph::<String, String>::read(&text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert_eq!(format!("{read:?}"), format!("{one:?}"));
        prop_assert_eq!(read.canonical(), text);
    }

    #[test]
    fn a_graph_begins_with_its_name_alone_and_no_other_first_line_reads(
        (given, _) in lists(),
        first in prop_oneof![Just("atomos-graph".to_owned()), "[ -~]{0,20}"],
    ) {
        // Q-535: the form's first line names it, with no number of a form,
        // and the reader takes that line alone.
        let text = graph(&given).canonical();
        let (head, rest) = text.split_once('\n').expect("a first line");
        prop_assert_eq!(head, "atomos-graph");
        let read = Graph::<String, String>::read(&format!("{first}\n{rest}"));
        prop_assert_eq!(read.is_ok(), first == "atomos-graph");
        if let Err(error) = read {
            prop_assert_eq!(atomos_error::said(&error), "line 1: \"atomos-graph\" was expected");
        }
    }

    #[test]
    fn whatever_the_reader_accepts_is_written_back_as_the_bytes_it_read(
        (given, _) in lists(),
        at in any::<prop::sample::Index>(),
        change in prop::sample::select(vec!["", "0", "1", "\t", "\n", "\\", "a", "9"]),
        removed in 0usize..3,
    ) {
        // Metamorphic: a written form with up to two characters taken out
        // and a short text put in their place, anywhere.
        let text = graph(&given).canonical();
        let mut characters: Vec<char> = text.chars().collect();
        let at = at.index(characters.len() + 1);
        let end = (at + removed).min(characters.len());
        characters.splice(at..end, change.chars());
        let changed: String = characters.into_iter().collect();
        if let Ok(read) = Graph::<String, String>::read(&changed) {
            prop_assert_eq!(read.canonical(), changed);
        }
    }
}

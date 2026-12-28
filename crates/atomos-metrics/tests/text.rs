// SPDX-License-Identifier: Apache-2.0

//! The text a program in a pod answers its scraper with, read back by a
//! reader of Prometheus's text format 1.0.0 written here apart from the
//! writer (<https://prometheus.io/docs/instrumenting/exposition_formats/>):
//! a `# HELP` and a `# TYPE` line a family, a name quoted where it is no
//! legacy name, label values quoted, a backslash, a double quote and a
//! line feed escaped, and a sample's value a number Go's and Rust's
//! readers both read. Every family written reads back as the samples its
//! values make, whatever text its descriptions, objects and fields hold.

use std::collections::BTreeMap;

use atomos_catalogue::runtime::Measure;
use atomos_metrics::histogram::{Distribution, Histogram};
use atomos_metrics::name::{LabelName, MetricName, RESERVED};
use atomos_metrics::{Family, LabelSet, Number, Points, Subject, Total, metric_name, text};
use proptest::prelude::*;

/// The interface the families are named under.
const INTERFACE: &str = "de.ts13.atomos.Example";

/// Two histograms' declarations: their bounds whole and fractional,
/// small and large.
static SPENT: Histogram = Histogram::constant(
    metric_name!("Example", "Spent"),
    Measure::Seconds,
    &[0.0, 0.000_05, 0.25, 1.0, 1e6],
);
static SIZE: Histogram = Histogram::constant(
    metric_name!("Example", "Size"),
    Measure::Bytes(atomos_catalogue::runtime::Bytes::Stored),
    &[1_024.0],
);

/// A line of the format, as the oracle reads it.
#[derive(Debug, Clone, PartialEq)]
enum Line {
    /// `# HELP <name> <text>`.
    Help(String, String),
    /// `# TYPE <name> <type>`.
    Type(String, String),
    /// A sample: its series' name, its labels in order, its value.
    Sample(String, Vec<(String, String)>, f64),
}

/// A quoted string at the start of `text`, unescaped, and what follows it.
fn quoted(text: &str) -> (String, &str) {
    let mut chars = text.char_indices();
    assert_eq!(chars.next().map(|(_, first)| first), Some('"'), "{text}");
    let mut out = String::new();
    while let Some((at, character)) = chars.next() {
        match character {
            '"' => return (out, &text[at + 1..]),
            '\\' => match chars.next().map(|(_, escaped)| escaped) {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                other => panic!("an escape the format has not: {other:?} in {text}"),
            },
            '\n' => panic!("a line feed in a quoted string: {text}"),
            other => out.push(other),
        }
    }
    panic!("an unended quoted string: {text}")
}

/// A help text unescaped: a backslash and a line feed.
fn unescaped(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if character == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                other => panic!("an escape a help text has not: {other:?}"),
            }
        } else {
            out.push(character);
        }
    }
    out
}

/// The lines of `text`, each read as the format says.
fn read(text: &str) -> Vec<Line> {
    let lines = text.strip_suffix('\n').map(|text| text.split('\n'));
    assert!(text.is_empty() || lines.is_some(), "{text}");
    lines
        .into_iter()
        .flatten()
        .map(|line| {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, rest) = quoted(rest);
                let help = rest.strip_prefix(' ').expect("a space before the help");
                return Line::Help(name, unescaped(help));
            }
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, rest) = quoted(rest);
                return Line::Type(name, rest.strip_prefix(' ').expect("a type").to_owned());
            }
            let rest = line.strip_prefix('{').expect("a quoted name in braces");
            let (name, mut rest) = quoted(rest);
            let mut labels = Vec::new();
            while let Some(label) = rest.strip_prefix(',') {
                let (label, value) = label.split_once('=').expect("a label's =");
                assert!(
                    label
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_'),
                    "a legacy label name: {label}"
                );
                let (value, after) = quoted(value);
                labels.push((label.to_owned(), value));
                rest = after;
            }
            let value = rest.strip_prefix("} ").expect("a space before the value");
            let number = if value == "+Inf" {
                f64::INFINITY
            } else {
                value.parse().expect("a number")
            };
            Line::Sample(name, labels, number)
        })
        .collect()
}

/// A number as the oracle compares it: a float of its value.
#[expect(
    clippy::cast_precision_loss,
    reason = "the oracle compares the value the reader reads, a double"
)]
fn double(number: Number) -> f64 {
    number
        .float()
        .unwrap_or_else(|| number.integer().unwrap_or_default() as f64)
}

/// The labels of `subject`'s sample: `first`, the object, the fields,
/// `last`, as the node's mapping orders a data point's attributes.
fn labels(
    subject: &Subject,
    first: Option<(&str, String)>,
    last: Option<(&str, String)>,
) -> Vec<(String, String)> {
    first
        .into_iter()
        .chain(subject.object.clone().map(|object| ("object", object)))
        .map(|(name, value)| (name.to_owned(), value))
        .chain(
            subject
                .labels
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.to_owned())),
        )
        .chain(last.map(|(name, value)| (name.to_owned(), value)))
        .collect()
}

/// The lines `families` make, as the format and atomos's mapping say,
/// written out from the families themselves.
#[expect(
    clippy::cast_precision_loss,
    reason = "the oracle compares the value the reader reads, a double"
)]
fn expected(families: &[Family]) -> Vec<Line> {
    let mut lines = Vec::new();
    for family in families.iter().filter(|family| !family.points().is_empty()) {
        let name = family.name().as_str().to_owned();
        let kind = match family.points() {
            Points::Counter(_) => "counter",
            Points::Gauge(_) | Points::Text(_) => "gauge",
            Points::Histogram(_) => "histogram",
        };
        lines.push(Line::Help(name.clone(), family.description().to_owned()));
        lines.push(Line::Type(name.clone(), kind.to_owned()));
        match family.points() {
            Points::Counter(totals) => lines.extend(totals.iter().map(|(subject, total)| {
                Line::Sample(
                    name.clone(),
                    labels(subject, None, None),
                    double(total.number()),
                )
            })),
            Points::Gauge(values) => lines.extend(values.iter().map(|(subject, value)| {
                Line::Sample(name.clone(), labels(subject, None, None), double(*value))
            })),
            Points::Text(texts) => lines.extend(texts.iter().map(|(subject, text)| {
                let value = Some(("value", text.clone()));
                Line::Sample(name.clone(), labels(subject, value, None), 1.0)
            })),
            Points::Histogram(readings) => {
                for (subject, reading) in readings {
                    let mut below = 0;
                    let bounds = reading.bounds().as_slice().iter().copied();
                    for (bound, count) in bounds.chain([f64::INFINITY]).zip(reading.counts()) {
                        below += count;
                        let bound = if bound.is_infinite() {
                            "+Inf".to_owned()
                        } else {
                            format!("{bound}")
                        };
                        lines.push(Line::Sample(
                            format!("{name}_bucket"),
                            labels(subject, None, Some(("le", bound))),
                            below as f64,
                        ));
                    }
                    lines.push(Line::Sample(
                        format!("{name}_sum"),
                        labels(subject, None, None),
                        double(reading.sum().number()),
                    ));
                    lines.push(Line::Sample(
                        format!("{name}_count"),
                        labels(subject, None, None),
                        below as f64,
                    ));
                }
            }
        }
    }
    lines
}

/// The oracle's lines with each bound said as the number it is, so that
/// `1e+06` and `1000000` are one bound.
fn bounds_as_numbers(lines: Vec<Line>) -> Vec<Line> {
    lines
        .into_iter()
        .map(|line| match line {
            Line::Sample(name, labels, value) => Line::Sample(
                name,
                labels
                    .into_iter()
                    .map(
                        |(label, text)| match (label.as_str(), text.parse::<f64>()) {
                            ("le", Ok(bound)) => (label, format!("{bound}")),
                            _ => (label, text),
                        },
                    )
                    .collect(),
                value,
            ),
            other => other,
        })
        .collect()
}

/// Any text a person or a program may give: any character, the format's
/// own among them.
fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,12}",
        proptest::collection::vec(
            prop_oneof![
                Just('"'),
                Just('\\'),
                Just('\n'),
                Just('{'),
                Just('}'),
                Just(','),
                Just('='),
                any::<char>()
            ],
            0..8
        )
        .prop_map(String::from_iter),
    ]
}

fn subject() -> impl Strategy<Value = Subject> {
    (
        proptest::option::of(any_text()),
        proptest::collection::btree_map("[a-z][a-z0-9_]{0,6}", any_text(), 0..3),
    )
        .prop_map(|(object, fields)| Subject {
            object,
            labels: fields
                .into_iter()
                .filter(|(name, _)| !RESERVED.contains(&name.as_str()))
                .filter_map(|(name, value)| Some((LabelName::read(&name).ok()?, value)))
                .collect::<LabelSet>(),
        })
}

fn number() -> impl Strategy<Value = Number> {
    prop_oneof![
        any::<i64>().prop_map(Number::from),
        any::<f64>().prop_filter_map("finite", Number::real),
    ]
}

/// A reading of `histogram`, its counts adding up to no more than an
/// `i64` counts.
fn reading(histogram: &'static Histogram) -> impl Strategy<Value = Distribution> {
    (
        proptest::collection::vec(0..=u64::MAX >> 4, histogram.bounds().buckets()),
        number(),
    )
        .prop_filter_map("a reading", |(counts, sum)| {
            Distribution::new(histogram.bounds(), &counts, Total::new(sum)?).ok()
        })
}

fn family() -> impl Strategy<Value = Family> {
    let name = "[A-Z][A-Za-z0-9_]{0,8}".prop_filter_map("a name", |member| {
        MetricName::read(INTERFACE, &format!("{INTERFACE}.{member}")).ok()
    });
    prop_oneof![
        (
            name.clone(),
            any_text(),
            proptest::collection::btree_map(subject(), number(), 0..3)
        )
            .prop_map(|(name, description, values)| {
                let totals = values
                    .into_iter()
                    .filter_map(|(subject, value)| Some((subject, Total::new(value)?)))
                    .collect();
                Family::counter(name, description, totals)
            }),
        (
            name.clone(),
            any_text(),
            proptest::collection::btree_map(subject(), number(), 0..3)
        )
            .prop_map(|(name, description, values)| Family::gauge(
                name,
                description,
                values
            )),
        (
            name,
            any_text(),
            proptest::collection::btree_map(subject(), any_text(), 0..3)
        )
            .prop_map(|(name, description, texts)| Family::text(name, description, texts)),
        (
            any_text(),
            proptest::collection::btree_map(subject(), reading(&SPENT), 0..3)
        )
            .prop_map(|(description, readings)| SPENT.family(description, readings)),
        (
            any_text(),
            proptest::collection::btree_map(subject(), reading(&SIZE), 0..3)
        )
            .prop_map(|(description, readings)| SIZE.family(description, readings)),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-OBSERVE-383. Technique: property. Oracle: relation
    /// -- the round trip through a reader of Prometheus's text format 1.0.0
    /// written apart from the writer: every family written reads back as the samples it makes,
    /// whatever its texts hold.
    #[test]
    fn every_family_written_reads_back_as_its_samples(
        families in proptest::collection::vec(family(), 0..4)
    ) {
        let written = text::written(&families);
        prop_assert_eq!(
            bounds_as_numbers(read(&written)),
            bounds_as_numbers(expected(&families))
        );
    }
}

/// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle: relation --
/// the round trip through the reader apart from the writer, over a family of each kind with the
/// format's own characters in every text, and the media type a scraper
/// asks for.
#[test]
fn a_family_of_each_kind_reads_back_through_the_reader_of_the_format() {
    let subject = Subject {
        object: Some("say \"{a}\",\n\\".to_owned()),
        labels: LabelSet::new().with(atomos_metrics::label_name!("route"), "/a\"b\\c\nd"),
    };
    let reading =
        Distribution::new(SPENT.bounds(), &[1, 0, 3, 0, 0, 2], Total::count(9)).expect("a reading");
    let families = [
        Family::counter(
            metric_name!("Example", "Pushes"),
            "Pushes \\ with \"quotes\"\nand lines",
            BTreeMap::from([(subject.clone(), Total::count(7))]),
        ),
        Family::text(
            metric_name!("Example", "State"),
            "",
            BTreeMap::from([(subject.clone(), "a \"state\"".to_owned())]),
        ),
        SPENT.family("Spent", BTreeMap::from([(subject, reading)])),
    ];
    let written = text::written(&families);
    assert_eq!(
        bounds_as_numbers(read(&written)),
        bounds_as_numbers(expected(&families))
    );
    assert_eq!(written.matches('\n').count(), 3 * 2 + 2 + 6 + 2);
    assert_eq!(
        text::CONTENT_TYPE,
        "text/plain; version=1.0.0; charset=utf-8; escaping=allow-utf-8"
    );
}

// SPDX-License-Identifier: Apache-2.0

//! Debian's formats held to what they are over any input of their shape
//! (M0.17): a paragraph written field by field reads as the fields written,
//! relationships written read as themselves, every version Policy writes
//! reads in its three parts, and the order of versions is a total order.

use std::cmp::Ordering;

use atomos_debian::paragraph::{self, Writer};
use atomos_debian::relation::{self, Alternative, Constraint, Operator, Relation};
use atomos_debian::version;
use proptest::collection::vec;
use proptest::prelude::*;

/// A field's name as Policy 5.1 allows one, a letter first so that it
/// starts with neither `#` nor `-`.
fn name() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z0-9!-9;-~]{0,12}"
}

/// A field's first line: no white space at either end, which a reader
/// takes away, and no line break.
fn first() -> impl Strategy<Value = String> {
    "([!-~]([ -~\t]{0,20}[!-~])?)?"
}

/// A continuation line: anything but blank, with no line break.
fn continued() -> impl Strategy<Value = String> {
    "[ \t]{0,2}[!-~][ -~\t]{0,20}"
}

/// A package's name as Policy 5.6.1 writes one.
fn package() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9+.-]{1,12}"
}

/// A version as Policy 5.6.12 writes one: an epoch now and then, an
/// upstream version that starts with a digit, a revision now and then.
fn written_version() -> impl Strategy<Value = String> {
    (
        proptest::option::of(0u16..1000),
        "[0-9][0-9A-Za-z.+~-]{0,10}",
        proptest::option::of("[0-9A-Za-z.+~]{1,6}"),
    )
        .prop_map(|(epoch, upstream, revision)| {
            let mut version = epoch.map_or_else(String::new, |epoch| format!("{epoch}:"));
            version.push_str(&upstream);
            if let Some(revision) = revision {
                version.push('-');
                version.push_str(&revision);
            }
            version
        })
        // An upstream version that ends with a hyphen and has no revision
        // after it is one Policy does not write.
        .prop_filter("a hyphen at the end", |version| !version.ends_with('-'))
}

/// One alternative of a relationship.
fn alternative() -> impl Strategy<Value = Alternative> {
    let operator = prop_oneof![
        Just(Operator::Earlier),
        Just(Operator::EarlierOrEqual),
        Just(Operator::Equal),
        Just(Operator::LaterOrEqual),
        Just(Operator::Later),
    ];
    (
        package(),
        proptest::option::of("[a-z0-9][a-z0-9-]{0,8}"),
        proptest::option::of((operator, written_version())),
    )
        .prop_map(|(name, architecture, constraint)| Alternative {
            name,
            architecture,
            constraint: constraint.map(|(operator, version)| Constraint { operator, version }),
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A paragraph written field by field reads as one paragraph of the
    /// fields written, in order, each first line and continuation line as
    /// it was handed to the writer.
    #[test]
    fn a_paragraph_written_reads_as_its_fields(
        fields in vec((name(), first(), vec(continued(), 0..4)), 1..8),
    ) {
        let mut writer = Writer::new();
        let mut kept = Vec::new();
        for (name, first, lines) in &fields {
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            if writer.multiline(name, first, &lines).is_ok() {
                kept.push((name.clone(), first.clone(), lines.iter().map(|line| (*line).to_owned()).collect::<Vec<_>>()));
            }
        }
        let text = writer.finished();
        let read = paragraph::read(&text).expect("a paragraph written reads");
        prop_assert_eq!(read.len(), 1);
        let theirs: Vec<(String, String, Vec<String>)> = read[0]
            .fields()
            .map(|(name, value)| {
                (name.to_owned(), value.first().to_owned(), value.lines().map(str::to_owned).collect())
            })
            .collect();
        prop_assert_eq!(theirs, kept);
    }

    /// Relationships written as Policy 7.1 writes them read as themselves.
    #[test]
    fn relationships_written_read_as_themselves(
        relations in vec(vec(alternative(), 1..4), 0..5),
    ) {
        let relations: Vec<Relation> = relations
            .into_iter()
            .map(|alternatives| Relation { alternatives })
            .collect();
        let written: Vec<String> = relations.iter().map(ToString::to_string).collect();
        prop_assert_eq!(relation::read(&written.join(", ")).expect("written relationships read"), relations);
    }

    /// Every version Policy writes reads, its three parts making the text
    /// again.
    #[test]
    fn a_version_written_reads_in_its_three_parts(written in written_version()) {
        let read = version::read(&written).expect("a version Policy writes reads");
        let mut again = if written.contains(':') { format!("{}:", read.epoch) } else { String::new() };
        again.push_str(read.upstream);
        if !read.revision.is_empty() {
            again.push('-');
            again.push_str(read.revision);
        }
        prop_assert_eq!(again, written);
    }

    /// The order of versions is a total order: each equal to itself, the
    /// same either way round, and transitive.
    #[test]
    fn the_order_of_versions_is_a_total_order(
        one in written_version(),
        two in written_version(),
        three in written_version(),
    ) {
        prop_assert_eq!(version::compare(&one, &one), Ordering::Equal);
        prop_assert_eq!(version::compare(&one, &two), version::compare(&two, &one).reverse());
        if version::compare(&one, &two) != Ordering::Greater && version::compare(&two, &three) != Ordering::Greater {
            prop_assert_ne!(version::compare(&one, &three), Ordering::Greater);
        }
    }
}

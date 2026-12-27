// SPDX-License-Identifier: Apache-2.0

//! The figures the site quotes, read from their measurements at every
//! build (`site.yaml`'s `figures`): the value where the measurement holds
//! it, the measurement's number and its date. A measurement that no longer
//! holds what a figure reads fails the build, naming the figure, so that a
//! page shows a number only while the measurement does -- and shows the new
//! one the build after a measurement is taken again in the same words.
//! A figure not measured yet is a gap the page marks, naming who measures
//! it, and only a draft is built with one (`--draft`).

use std::collections::BTreeMap;
use std::path::Path;

use super::Error;
use super::sources::{Figure, Place};

/// A figure as the site quotes it: read from its measurement, or a gap.
#[derive(Debug, PartialEq)]
pub(super) enum Quoted {
    /// Read.
    Measured(Read),
    /// Not measured yet: who measures it.
    Pending(String),
}

/// A figure, read.
#[derive(Debug, PartialEq)]
pub(super) struct Read {
    /// As the measurement writes it, emphasis and a range after it left
    /// out: `4.8 s`, `0.17 to 0.20`.
    pub(super) value: String,
    /// The number it starts with, its thousands' commas left out: what a
    /// chart draws.
    pub(super) number: f64,
    /// The measurement's number, the first four digits of its file's name.
    pub(super) measurement: String,
    /// The measurement's date, its `**Date:**` line.
    pub(super) date: String,
    /// The measurement's file, from the workspace.
    pub(super) source: String,
}

/// A figure's `value` as a counter shows it: the number it starts with, as
/// written, a range written with an en dash whole, and the rest after it,
/// `("4.8", "s")`, `("9–10", "ms")`, `("0.17", "to 0.20 s")`.
pub(super) fn split(value: &str) -> (&str, &str) {
    let numeral = |text: &str| {
        text.find(|character: char| {
            !(character.is_ascii_digit() || character == ',' || character == '.')
        })
        .unwrap_or(text.len())
    };
    let mut end = numeral(value);
    if let Some(rest) = value[end..].strip_prefix('–') {
        let more = numeral(rest);
        if end > 0 && more > 0 {
            end += '–'.len_utf8() + more;
        }
    }
    (&value[..end], value[end..].trim_start())
}

/// Every figure of `figures`, read from its measurement beneath
/// `workspace`, or the gap of one not measured yet; or every figure that
/// could not be read, a line each.
pub(super) fn read(
    workspace: &Path,
    figures: &[Figure],
) -> Result<BTreeMap<String, Quoted>, Error> {
    let mut read = BTreeMap::new();
    let mut faults = Vec::new();
    for figure in figures {
        if let Some(Place::Pending { by }) = figure.place() {
            read.insert(figure.id.clone(), Quoted::Pending(by.to_owned()));
            continue;
        }
        match one(workspace, figure) {
            Ok(found) => {
                read.insert(figure.id.clone(), Quoted::Measured(found));
            }
            Err(why) => faults.push(format!(
                "the figure {} is not in {}: {why}",
                figure.id,
                figure.source.as_deref().unwrap_or("any measurement")
            )),
        }
    }
    if faults.is_empty() {
        Ok(read)
    } else {
        Err(Error::Faults(faults))
    }
}

/// One figure, read; or why it could not be.
fn one(workspace: &Path, figure: &Figure) -> Result<Read, String> {
    let source = figure.source.as_deref().ok_or("it says no place")?;
    let text = std::fs::read_to_string(workspace.join(source)).map_err(|error| {
        format!(
            "the measurement cannot be read: {}",
            atomos_error::said(&error)
        )
    })?;
    let measurement = Path::new(source)
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.get(..4))
        .filter(|number| number.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or("its file's name does not start with the measurement's four digits")?
        .to_owned();
    let date = text
        .lines()
        .find_map(|line| line.strip_prefix("**Date:** "))
        // The date alone, where the line goes on with the question.
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or("the measurement has no **Date:** line")?
        .to_owned();
    let lines = || {
        text.lines().skip_while(|line| {
            figure
                .after
                .as_deref()
                .is_some_and(|after| !line.contains(after))
        })
    };
    if let Some(after) = &figure.after
        && lines().next().is_none()
    {
        return Err(format!("no line holds {after:?}, after which it is"));
    }
    let found = match figure.place() {
        Some(Place::Cell { row, cell }) => lines()
            .find(|line| line.starts_with(row))
            .ok_or_else(|| format!("no table row starts with {row:?}"))
            .and_then(|line| {
                // The text before the first `|` and after the last is no
                // cell; the first cell is the row's name.
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                cells
                    .get(1..cells.len().saturating_sub(1))
                    .and_then(|inner| inner.get(cell).copied())
                    .ok_or_else(|| format!("the row that starts with {row:?} has no cell {cell}"))
            })?,
        Some(Place::Between { before, after }) => lines()
            .find_map(|line| {
                let (_, rest) = line.split_once(before)?;
                rest.split_once(after).map(|(found, _)| found)
            })
            .ok_or_else(|| format!("no line holds {before:?} and then {after:?}"))?,
        Some(Place::Pending { .. }) | None => return Err("it says no place".to_owned()),
    };
    let value = cleaned(found);
    let number = leading(&value).ok_or_else(|| format!("{value:?} starts with no number"))?;
    Ok(Read {
        value,
        number,
        measurement,
        date,
        source: source.to_owned(),
    })
}

/// A value as a page shows it: without `**`, and without a parenthesised
/// range after it -- `820 ms (812–820)` is `820 ms`.
fn cleaned(found: &str) -> String {
    let plain = found.replace("**", "");
    let plain = plain.split(" (").next().unwrap_or_default();
    plain.trim().to_owned()
}

/// The number `value` starts with, its commas left out.
fn leading(value: &str) -> Option<f64> {
    let digits: String = value
        .chars()
        .take_while(|character| character.is_ascii_digit() || matches!(character, ',' | '.'))
        .filter(|character| *character != ',')
        .collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Quoted, Read, cleaned, leading, read, split};
    use crate::site::Error;
    use crate::site::sources::Figure;

    /// A figure of `source`, at a cell or between two texts.
    fn figure(
        id: &str,
        source: &str,
        cell: Option<(&str, usize)>,
        between: Option<[&str; 2]>,
    ) -> Figure {
        Figure {
            id: id.to_owned(),
            source: Some(source.to_owned()),
            pending: None,
            row: cell.map(|(row, _)| row.to_owned()),
            cell: cell.map(|(_, cell)| cell),
            between: between.map(|texts| texts.map(str::to_owned).to_vec()),
            after: None,
        }
    }

    /// A workspace with one measurement.
    fn workspace(name: &str, text: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(directory.path().join("docs/measurements")).expect("made");
        std::fs::write(directory.path().join("docs/measurements").join(name), text)
            .expect("written");
        directory
    }

    const MEASUREMENT: &str = "# 0091 -- A build\n\n**Date:** 2026-12-13 · **Question:** how long?\n\
        **Answer:** **0.17 to 0.20 seconds, and 128 MiB.**\n\n\
        Before:\n\n| | Cold | Warm |\n| --- | --- | --- |\n| Build | 328 s | 4.6 s |\n\n\
        After, the same machine:\n\n\
        | | Cold | Warm |\n| --- | --- | --- |\n| Build | 156 s | **4.8 s** |\n\
        | Boot | 820 ms (812–820) | 1,990 ms |\n";

    #[test]
    fn a_value_is_split_into_the_number_a_counter_counts_and_the_rest() {
        assert_eq!(split("4.8 s"), ("4.8", "s"));
        assert_eq!(split("100,000"), ("100,000", ""));
        assert_eq!(split("0.17 to 0.20 s"), ("0.17", "to 0.20 s"));
        assert_eq!(split("3.2 Gbit/s"), ("3.2", "Gbit/s"));
        assert_eq!(split("about 3"), ("", "about 3"));
        assert_eq!(split("9–10 ms"), ("9–10", "ms"));
        assert_eq!(split("9– ms"), ("9", "– ms"));
        assert_eq!(split("–10 ms"), ("", "–10 ms"));
    }

    #[test]
    fn a_figure_is_read_from_its_cell_or_between_its_texts_with_the_measurements_date() {
        let directory = workspace("0091-a-build.md", MEASUREMENT);
        let source = "docs/measurements/0091-a-build.md";
        let after = |mut figure: Figure| {
            figure.after = Some("After, the same".to_owned());
            figure
        };
        let figures = [
            figure("before", source, Some(("| Build |", 1)), None),
            after(figure("cold", source, Some(("| Build |", 1)), None)),
            after(figure("warm", source, Some(("| Build |", 2)), None)),
            figure("boot", source, Some(("| Boot |", 1)), None),
            figure("later", source, Some(("| Boot |", 2)), None),
            figure(
                "vault",
                source,
                None,
                Some(["**Answer:** **", " seconds, and"]),
            ),
        ];
        let read = read(directory.path(), &figures).expect("read");
        let measured = |id: &str| match &read[id] {
            Quoted::Measured(read) => read,
            Quoted::Pending(by) => panic!("{id}: pending, by {by}"),
        };
        let value = |id: &str| (measured(id).value.as_str(), measured(id).number);
        assert_eq!(value("before"), ("328 s", 328.0));
        assert_eq!(value("cold"), ("156 s", 156.0));
        assert_eq!(value("warm"), ("4.8 s", 4.8));
        assert_eq!(value("boot"), ("820 ms", 820.0));
        assert_eq!(value("later"), ("1,990 ms", 1990.0));
        assert_eq!(value("vault"), ("0.17 to 0.20", 0.17));
        assert_eq!(
            *measured("cold"),
            Read {
                value: "156 s".to_owned(),
                number: 156.0,
                measurement: "0091".to_owned(),
                date: "2026-12-13".to_owned(),
                source: source.to_owned(),
            }
        );
    }

    #[test]
    fn a_figure_not_measured_yet_is_a_gap_that_names_who_measures_it() {
        let directory = workspace("0091-a-build.md", MEASUREMENT);
        let figures = [Figure {
            source: None,
            pending: Some("the lane that measures it".to_owned()),
            ..figure("size", "", None, None)
        }];
        let read = read(directory.path(), &figures).expect("read");
        assert_eq!(
            read["size"],
            Quoted::Pending("the lane that measures it".to_owned())
        );
    }

    /// Verifies: C-SITE-4.
    #[test]
    fn every_figure_a_measurement_no_longer_holds_is_named_with_why() {
        let directory = workspace("0091-a-build.md", MEASUREMENT);
        std::fs::write(
            directory.path().join("docs/measurements/0092-undated.md"),
            "| Build | 1 s |\n",
        )
        .expect("written");
        std::fs::write(
            directory.path().join("docs/measurements/notes.md"),
            "**Date:** x\n",
        )
        .expect("written");
        let source = "docs/measurements/0091-a-build.md";
        let figures = [
            figure("row", source, Some(("| Built |", 1)), None),
            figure("cell", source, Some(("| Build |", 3)), None),
            figure("text", source, None, Some(["took ", " s"])),
            figure("word", source, Some(("| | Cold |", 1)), None),
            figure("place", source, None, None),
            figure(
                "gone",
                "docs/measurements/0093-gone.md",
                None,
                Some(["a", "b"]),
            ),
            figure(
                "date",
                "docs/measurements/0092-undated.md",
                Some(("| Build |", 1)),
                None,
            ),
            figure("name", "docs/measurements/notes.md", None, Some(["a", "b"])),
            Figure {
                after: Some("Never".to_owned()),
                ..figure("after", source, None, Some(["a", "b"]))
            },
            Figure {
                source: None,
                ..figure("nowhere", source, Some(("| Build |", 1)), None)
            },
        ];
        let Err(Error::Faults(faults)) = read(directory.path(), &figures) else {
            panic!("refused");
        };
        let expected = [
            format!("the figure row is not in {source}: no table row starts with \"| Built |\""),
            format!(
                "the figure cell is not in {source}: the row that starts with \"| Build |\" has \
                 no cell 3"
            ),
            format!("the figure text is not in {source}: no line holds \"took \" and then \" s\""),
            format!("the figure word is not in {source}: \"Cold\" starts with no number"),
            format!("the figure place is not in {source}: it says no place"),
            "the figure date is not in docs/measurements/0092-undated.md: the measurement has \
             no **Date:** line"
                .to_owned(),
            "the figure name is not in docs/measurements/notes.md: its file's name does not \
             start with the measurement's four digits"
                .to_owned(),
            format!(
                "the figure after is not in {source}: no line holds \"Never\", after which it is"
            ),
            "the figure nowhere is not in any measurement: it says no place".to_owned(),
        ];
        for line in expected {
            assert!(faults.contains(&line), "{line}: {faults:#?}");
        }
        assert!(
            faults.iter().any(|fault| fault.starts_with(
                "the figure gone is not in docs/measurements/0093-gone.md: the measurement \
                 cannot be read: "
            )),
            "{faults:#?}"
        );
        assert_eq!(faults.len(), 10);
        assert!(Path::new(source).is_relative());
    }

    #[test]
    fn a_value_is_shown_plain_and_counted_from_its_first_number() {
        assert_eq!(cleaned(" **184** "), "184");
        assert_eq!(cleaned("2,033 ms (1,973–2,041)"), "2,033 ms");
        assert_eq!(leading("761,898 lines"), Some(761_898.0));
        assert_eq!(leading("4.2 to 4.4"), Some(4.2));
        assert_eq!(leading("none"), None);
    }
}

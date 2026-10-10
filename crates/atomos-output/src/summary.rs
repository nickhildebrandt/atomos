// SPDX-License-Identifier: Apache-2.0

//! The summary a command ends with: laid out, in a frame, not a heap of lines.
//!
//! A summary is sections of rows, and a row is cells: a name and its value,
//! or as many columns as a table needs. Within a section the columns line up;
//! the last one takes the rest of the width and wraps, so that a long path or
//! a reason is still all there on a narrow terminal, under itself.

use crate::look::{self, Look};

/// What a command did, laid out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    title: String,
    sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    heading: Option<String>,
    rows: Vec<Vec<String>>,
}

/// The gap between two columns.
const GAP: usize = 2;

impl Summary {
    /// A summary under a title: `Build complete`.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            sections: vec![Section {
                heading: None,
                rows: Vec::new(),
            }],
        }
    }

    /// A row in the section begun last: its cells, left to right.
    pub fn row<C: Into<String>>(&mut self, cells: impl IntoIterator<Item = C>) -> &mut Self {
        let row = cells.into_iter().map(Into::into).collect();
        if let Some(section) = self.sections.last_mut() {
            section.rows.push(row);
        }
        self
    }

    /// A new section, under a heading of its own.
    pub fn section(&mut self, heading: impl Into<String>) -> &mut Self {
        self.sections.push(Section {
            heading: Some(heading.into()),
            rows: Vec::new(),
        });
        self
    }

    /// The summary in its frame, at most `width` wide.
    pub(crate) fn framed(&self, look: Look, width: usize) -> String {
        let sections: Vec<&Section> = self
            .sections
            .iter()
            .filter(|section| section.heading.is_some() || !section.rows.is_empty())
            .collect();
        let inner = self.inner(&sections, width);
        let mut lines = vec![rule(look, '\u{250c}', Some(&self.title), '\u{2510}', inner)];
        for (index, section) in sections.iter().enumerate() {
            match &section.heading {
                Some(heading) => {
                    lines.push(rule(look, '\u{251c}', Some(heading), '\u{2524}', inner));
                }
                None if index > 0 => {
                    lines.push(rule(look, '\u{251c}', None, '\u{2524}', inner));
                }
                None => {}
            }
            let bar = look.dim("\u{2502}");
            for line in section.laid_out(inner) {
                let padding = " ".repeat(inner.saturating_sub(look::width(&line)));
                lines.push(format!("{bar} {line}{padding} {bar}"));
            }
        }
        lines.push(rule(look, '\u{2514}', None, '\u{2518}', inner));
        let mut framed = lines.join("\n");
        framed.push('\n');
        framed
    }

    /// The width inside the frame: what the widest line needs, within what
    /// there is.
    fn inner(&self, sections: &[&Section], width: usize) -> usize {
        let headings = std::iter::once(&self.title)
            .chain(
                sections
                    .iter()
                    .filter_map(|section| section.heading.as_ref()),
            )
            .map(|heading| look::width(heading) + 2);
        let rows = sections.iter().map(|section| section.natural());
        let natural = headings.chain(rows).max().unwrap_or(0);
        natural.min(width.saturating_sub(4)).max(20)
    }
}

impl Section {
    /// How many columns its widest row has.
    fn columns(&self) -> usize {
        self.rows.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// The natural width of each column: its widest cell.
    fn widths(&self) -> Vec<usize> {
        let mut widths = vec![0; self.columns()];
        for row in &self.rows {
            for (column, cell) in row.iter().enumerate() {
                widths[column] = widths[column].max(look::width(cell));
            }
        }
        widths
    }

    /// The width it needs with nothing wrapped.
    fn natural(&self) -> usize {
        let widths = self.widths();
        widths.iter().sum::<usize>() + GAP * widths.len().saturating_sub(1)
    }

    /// Its rows as lines of `inner` columns at most, the last column taking
    /// the rest and wrapping in it.
    fn laid_out(&self, inner: usize) -> Vec<String> {
        let mut widths = self.widths();
        let columns = widths.len();
        let available = inner.saturating_sub(GAP * columns.saturating_sub(1));
        // The columns before the last as wide as they need, unless that
        // leaves the last less than both what it needs and half the room:
        // then a third of the room each, at most.
        let fixed: usize = widths.iter().take(columns.saturating_sub(1)).sum();
        let last = widths.last().copied().unwrap_or(0);
        let crowded = available.saturating_sub(fixed) < last.min(available / 2);
        let mut used = 0;
        for width in widths.iter_mut().take(columns.saturating_sub(1)) {
            if crowded {
                *width = (*width).min(available / 3).max(1);
            }
            used += *width;
        }
        if let Some(last) = widths.last_mut() {
            *last = available.saturating_sub(used).max(1);
        }
        let mut lines = Vec::new();
        for row in &self.rows {
            let cells: Vec<Vec<String>> = row
                .iter()
                .zip(&widths)
                .map(|(cell, width)| look::wrap(cell, *width))
                .collect();
            let height = cells.iter().map(Vec::len).max().unwrap_or(1);
            for at in 0..height {
                let mut line = String::new();
                for (column, cell) in cells.iter().enumerate() {
                    let text = cell.get(at).map_or("", String::as_str);
                    line.push_str(text);
                    if column + 1 < cells.len() {
                        let fill = widths[column].saturating_sub(look::width(text)) + GAP;
                        line.push_str(&" ".repeat(fill));
                    }
                }
                lines.push(line.trim_end().to_owned());
            }
        }
        lines
    }
}

/// A horizontal line of the frame, with a heading in it or without.
fn rule(look: Look, left: char, heading: Option<&str>, right: char, inner: usize) -> String {
    let across = inner + 2;
    match heading {
        Some(heading) => {
            let fill = across.saturating_sub(look::width(heading) + 3);
            format!(
                "{} {} {}",
                look.dim(&format!("{left}\u{2500}")),
                look.strong(heading),
                look.dim(&format!("{}{right}", "\u{2500}".repeat(fill)))
            )
        }
        None => look.dim(&format!("{left}{}{right}", "\u{2500}".repeat(across))),
    }
}

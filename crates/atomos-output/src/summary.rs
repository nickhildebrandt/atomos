// SPDX-License-Identifier: Apache-2.0

//! The summary a command ends with: laid out, in a frame, not a heap of lines.
//!
//! A summary is sections of rows, and a row is cells: a name and its value,
//! or as many columns as a table needs. Within a section the columns line up;
//! the last one takes the rest of the width and wraps, so that a reason is
//! still all there on a narrow terminal, under itself.
//!
//! **Nothing is cut** (decision 0028, 2026-12-13): a cell wraps at its spaces
//! and never inside a word. A column before the last never grows past its fair
//! share for one long word; a cell with a word wider than its column -- a
//! path, most often -- is set on lines of its own, from the frame's left edge
//! across its whole width, between the cells before it and those after it;
//! and a word wider than even that runs past the frame's right edge, whole.
//! No line of the frame is empty, and within a cell words are one space apart:
//! two spaces or more are always the gap between two columns.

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
    /// A summary under a title: `Build complete`, escaped as every text of
    /// it is.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: crate::escaped(title.into()),
            sections: vec![Section {
                heading: None,
                rows: Vec::new(),
            }],
        }
    }

    /// A row in the section begun last: its cells, left to right.
    pub fn row<C: Into<String>>(&mut self, cells: impl IntoIterator<Item = C>) -> &mut Self {
        let row = cells
            .into_iter()
            .map(|cell| spaced(&crate::escaped(cell.into())))
            .collect();
        self.pushed(row);
        self
    }

    /// A new section, under a heading of its own.
    pub fn section(&mut self, heading: impl Into<String>) -> &mut Self {
        self.sections.push(Section {
            heading: Some(crate::escaped(heading.into())),
            rows: Vec::new(),
        });
        self
    }

    /// A summary under `title`, escaped already: a
    /// [`crate::Disclosure`]'s marks, which escaping would not leave as
    /// they are.
    pub(crate) fn of_marks(title: String) -> Self {
        Self {
            title,
            sections: vec![Section {
                heading: None,
                rows: Vec::new(),
            }],
        }
    }

    /// [`Summary::row`] of cells escaped already.
    pub(crate) fn row_of_marks(&mut self, row: &[String]) {
        self.pushed(row.iter().map(|cell| spaced(cell)).collect());
    }

    /// `row` in the section begun last: there is one from the first.
    fn pushed(&mut self, row: Vec<String>) {
        if let Some(section) = self.sections.last_mut() {
            section.rows.push(row);
        }
    }

    /// [`Summary::section`] under a heading escaped already.
    pub(crate) fn section_of_marks(&mut self, heading: String) {
        self.sections.push(Section {
            heading: Some(heading),
            rows: Vec::new(),
        });
    }

    /// The summary in its frame, `width` wide.
    pub(crate) fn framed(&self, look: Look, width: usize) -> String {
        let sections: Vec<&Section> = self
            .sections
            .iter()
            .filter(|section| section.heading.is_some() || !section.rows.is_empty())
            .collect();
        // As wide as every other line: the frame's right edge where the
        // steps' times are.
        let inner = width.saturating_sub(4).max(20);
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
}

impl Section {
    /// How many columns its widest row has.
    fn columns(&self) -> usize {
        self.rows.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// The natural width of each column: its widest cell.
    fn natural(&self) -> Vec<usize> {
        let mut widths = vec![0; self.columns()];
        for row in &self.rows {
            for (column, cell) in row.iter().enumerate() {
                widths[column] = widths[column].max(look::width(cell));
            }
        }
        widths
    }

    /// The width of each column in `inner` columns: those before the last as
    /// wide as their widest cell, unless that leaves the last less than both
    /// what it needs and half the room -- or is more than the room. Then each
    /// is its fair share at most -- a third of the room, and no more than
    /// leaves the last a third -- and as wide as the widest of its cells that
    /// fit in that: a cell with a word wider is set on lines of its own
    /// ([`row_laid_out`]) rather than widening its column for every row. The
    /// last takes the rest.
    fn widths(&self, inner: usize) -> Vec<usize> {
        let mut widths = self.natural();
        let columns = widths.len();
        let available = inner.saturating_sub(GAP * columns.saturating_sub(1));
        let fixed: usize = widths.iter().take(columns.saturating_sub(1)).sum();
        let last = widths.last().copied().unwrap_or(0);
        let crowded = fixed + last.min(available / 2) > available;
        let share = (available / 3).min(available * 2 / 3 / columns.saturating_sub(1).max(1));
        let mut used = 0;
        for (column, width) in widths
            .iter_mut()
            .enumerate()
            .take(columns.saturating_sub(1))
        {
            if crowded {
                *width = self.held(column, share).max(1);
            }
            used += *width;
        }
        if let Some(last) = widths.last_mut() {
            *last = available.saturating_sub(used).max(1);
        }
        widths
    }

    /// How wide `column` has to be for every cell of it whose words fit in
    /// `share`, wrapped in no more than that.
    fn held(&self, column: usize, share: usize) -> usize {
        self.rows
            .iter()
            .filter_map(|row| row.get(column))
            .filter(|cell| look::widest_word(cell) <= share)
            .map(|cell| look::width(cell).min(share))
            .max()
            .unwrap_or(0)
    }

    /// Its rows as lines of `inner` columns, but for a word wider than that.
    fn laid_out(&self, inner: usize) -> Vec<String> {
        let widths = self.widths(inner);
        self.rows
            .iter()
            .flat_map(|row| row_laid_out(row, &widths, inner))
            .collect()
    }
}

/// One row as its lines, in reading order: its cells side by side, each
/// wrapped in its column at its spaces; and a cell with a word wider than its
/// column -- a path, most often, or a long name before the last column -- on
/// lines of its own between the cells before it and those after it, from the
/// frame's left edge and across its whole width, where it has the most room
/// there is. A word wider than even that runs past the frame's right edge,
/// whole.
fn row_laid_out(row: &[String], widths: &[usize], inner: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut beside: Vec<(usize, &str)> = Vec::new();
    for (column, cell) in row.iter().enumerate() {
        if look::widest_word(cell) <= widths[column] {
            beside.push((column, cell));
        } else {
            lines.extend(side_by_side(&std::mem::take(&mut beside), widths));
            lines.extend(look::wrap(cell, inner));
        }
    }
    lines.extend(side_by_side(&beside, widths));
    // A line with nothing on it says nothing: a row of empty cells, or the
    // empty label beside a cell set under it, is no line of the frame.
    lines.retain(|line| !line.is_empty());
    lines
}

/// Cells in their columns, each wrapped in its own, side by side: the column
/// of each, and its text.
fn side_by_side(cells: &[(usize, &str)], widths: &[usize]) -> Vec<String> {
    let wrapped: Vec<(usize, Vec<String>)> = cells
        .iter()
        .map(|&(column, cell)| (column, look::wrap(cell, widths[column])))
        .collect();
    let height = wrapped.iter().map(|(_, lines)| lines.len()).max();
    (0..height.unwrap_or(0))
        .map(|at| {
            let mut line = String::new();
            for (column, lines) in &wrapped {
                let text = lines.get(at).map_or("", String::as_str);
                if !text.is_empty() {
                    let start: usize = widths[..*column].iter().map(|width| width + GAP).sum();
                    line.push_str(&" ".repeat(start.saturating_sub(look::width(&line))));
                    line.push_str(text);
                }
            }
            line
        })
        .collect()
}

/// A cell, escaped already, as the frame says it: its words one space
/// apart, its lines as it broke them. Two spaces or more are the gap between two columns and never
/// inside one, so that a person -- or a test -- reads where a cell ends.
fn spaced(cell: &str) -> String {
    cell.split('\n')
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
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

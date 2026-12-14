// SPDX-License-Identifier: Apache-2.0

//! A command's summary read back as a person reads it (decision 0028): a row
//! by its label, its cells down their columns, wherever the frame wrapped
//! them or set one on lines of its own.
//!
//! What it reads by is what the frame guarantees: within a cell words are one
//! space apart, so two spaces or more are always the gap between two columns;
//! a cell beside others begins where its column begins, the same in every
//! line of a section; a cell with a word wider than its column is on lines of
//! its own, from the frame's left edge, between the cells before it and those
//! after it, wrapped across the frame's whole width; and no line inside the
//! frame is empty.
//!
//! A machine-readable form would need none of this, and is `--json`'s
//! (roadmap M3.19). Until then two layouts read alike, to a person and here:
//! a row whose label is empty -- the vault's further fingerprints under the
//! one labelled -- is read as more of the row above it, as it is meant; and
//! a label alone right after a word wider than the whole frame is read as
//! the next line of that word's cell, which it could be.
//!
//! A cell set on lines of its own after the last column a section has is
//! told from the next row's label by the room it would have needed: a
//! column after that one begins two spaces after its widest cell, and the
//! cell's first word did not fit between there and the frame's edge -- and
//! is wider than the labels' column, which a label's words never are. A
//! section in which every row's last cell
//! is on lines of its own -- every path of a build's files too wide beside
//! its size, as a long workspace's are -- has no column for it otherwise.

/// The value after `label` in the summary `said` ends with: the row's cells
/// after the label, in their order, each read down its column and joined by
/// a space -- wherever its label wrapped, wherever a cell of it wrapped or
/// was set on lines of its own.
pub(crate) fn report_line(said: &str, label: &str) -> String {
    // The frame's top line: two corners and two spaces more than its inside.
    let inner = said
        .lines()
        .find(|line| line.starts_with('\u{250c}'))
        .map_or(0, |line| line.chars().count().saturating_sub(4));
    for section in sections(said) {
        let starts = column_starts(&section);
        let ends = column_ends(&section, &starts);
        for at in 0..section.len() {
            if let Some(after) = labelled(&section, at, label) {
                return Row::new(&starts, &ends, inner)
                    .read(&section[at..after], &section[after..]);
            }
        }
    }
    panic!("the summary has no row {label:?}:\n{said}")
}

/// The sections of a framed summary: the lines between two of its rules,
/// each without its borders.
fn sections(said: &str) -> Vec<Vec<&str>> {
    let mut sections = vec![Vec::new()];
    for line in said.lines() {
        if let Some(inside) = line
            .strip_prefix("\u{2502} ")
            .and_then(|row| row.strip_suffix("\u{2502}"))
        {
            if let Some(lines) = sections.last_mut() {
                lines.push(inside.trim_end());
            }
        } else if line.starts_with(['\u{250c}', '\u{251c}', '\u{2514}']) {
            sections.push(Vec::new());
        }
    }
    sections.retain(|lines| !lines.is_empty());
    sections
}

/// Where each column of a section begins: wherever a cell begins in one of
/// its lines.
fn column_starts(section: &[&str]) -> Vec<usize> {
    let mut starts: Vec<usize> = section
        .iter()
        .flat_map(|line| cells_of(line))
        .map(|(start, _)| start)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

/// Where each column of a section ends, `starts` its beginnings: the
/// widest cell that begins there, in any of its lines.
fn column_ends(section: &[&str], starts: &[usize]) -> Vec<usize> {
    starts
        .iter()
        .map(|&start| {
            section
                .iter()
                .flat_map(|line| cells_of(line))
                .filter(|&(begins, _)| begins == start)
                .map(|(_, text)| start + text.chars().count())
                .max()
                .unwrap_or(start)
        })
        .collect()
}

/// Whether a row labelled `label` begins at line `at`: its first cell, from
/// the left edge, in that line and in as many under it as it wrapped onto.
/// The line after the label's last, where it does.
fn labelled(section: &[&str], at: usize, label: &str) -> Option<usize> {
    let mut read = String::new();
    for (line, text) in section.iter().enumerate().skip(at) {
        let (0, first) = *cells_of(text).first()? else {
            return None;
        };
        if !read.is_empty() {
            read.push(' ');
        }
        read.push_str(first);
        if read == label {
            return Some(line + 1);
        }
        if !label.starts_with(&format!("{read} ")) {
            return None;
        }
    }
    None
}

/// A row being read: its cells column by column, as far as it has reached.
struct Row<'a> {
    starts: &'a [usize],
    /// Where each of the columns `starts` begins ends.
    ends: &'a [usize],
    inner: usize,
    columns: Vec<Vec<&'a str>>,
    reached: usize,
    /// The column of the cell set on lines of its own that the last line
    /// read was of, and that line.
    own: Option<(usize, &'a str)>,
}

impl<'a> Row<'a> {
    fn new(starts: &'a [usize], ends: &'a [usize], inner: usize) -> Self {
        Self {
            starts,
            ends,
            inner,
            columns: vec![Vec::new(); starts.len().max(2)],
            reached: 0,
            own: None,
        }
    }

    /// The cells after the label, from the label's own lines and the lines
    /// under them up to the next row's.
    fn read(mut self, label: &[&'a str], under: &[&'a str]) -> String {
        for line in label {
            for (start, text) in cells_of(line).into_iter().skip(1) {
                self.beside(start, text);
            }
        }
        for line in under {
            match cells_of(line).as_slice() {
                [(0, text)] if self.is_own(text) => self.set_own(text),
                [(0, _), ..] => break,
                cells => {
                    self.own = None;
                    for &(start, text) in cells {
                        self.beside(start, text);
                    }
                }
            }
        }
        self.columns[1..]
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A cell's text in the column that begins at `start`.
    fn beside(&mut self, start: usize, text: &'a str) {
        let column = self
            .starts
            .iter()
            .position(|&begins| begins == start)
            .unwrap_or(0)
            .max(1);
        self.columns[column].push(text);
        self.reached = self.reached.max(column);
    }

    /// Whether a line from the left edge, `text` alone, is of a cell of this
    /// row set on lines of its own: the next line of the one above, where
    /// its first word would not have fit on that; or the first, where the
    /// row has a column left to reach, or where it has none and the first
    /// word -- wider than a label's column, so no label's -- would not have
    /// fit in a column after its last.
    fn is_own(&self, text: &str) -> bool {
        let word = text.split(' ').next().unwrap_or_default().chars().count();
        if let Some((_, above)) = self.own {
            return above.chars().count() + 1 + word > self.inner;
        }
        // A label's words fit its column, which ends two spaces before the
        // next begins.
        let label = self.starts.get(1).map_or(0, |next| next.saturating_sub(2));
        self.reached + 1 < self.columns.len()
            || (word > label
                && self
                    .ends
                    .get(self.reached)
                    .is_some_and(|end| end + 2 + word > self.inner))
    }

    /// A line of a cell set on lines of its own.
    fn set_own(&mut self, text: &'a str) {
        let column = self.own.map_or(self.reached + 1, |(column, _)| column);
        if column == self.columns.len() {
            self.columns.push(Vec::new());
        }
        self.columns[column].push(text);
        self.reached = column;
        self.own = Some((column, text));
    }
}

/// The cells of a line of a summary's frame, each with the column it starts
/// in, counted in characters: text between runs of two spaces or more, the
/// gap between columns.
fn cells_of(row: &str) -> Vec<(usize, &str)> {
    let mut cells = Vec::new();
    let mut begun: Option<(usize, usize)> = None;
    let mut spaces = 0;
    for (column, (at, character)) in row.char_indices().enumerate() {
        if character == ' ' {
            spaces += 1;
            if spaces == 2
                && let Some((start, from)) = begun.take()
            {
                cells.push((start, row[from..at - 1].trim_end()));
            }
            continue;
        }
        if begun.is_none() {
            begun = Some((column, at));
        }
        spaces = 0;
    }
    if let Some((start, from)) = begun {
        cells.push((start, row[from..].trim_end()));
    }
    cells
}

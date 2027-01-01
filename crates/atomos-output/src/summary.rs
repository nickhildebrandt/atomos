// SPDX-License-Identifier: Apache-2.0

//! The summary a command ends with: laid out, in a frame, not a heap of lines.
//!
//! A summary is sections of rows. A **list** is a name and its value a row
//! ([`Summary::row`]); a **table** has its columns named, in sentence case
//! as the summary's titles are, from the moment it is begun
//! ([`Summary::table`]): a table whose columns nobody named cannot be built,
//! so that no reader is left to guess which column is which. Within a
//! section the columns line up; the last one takes the rest of the width and
//! wraps, so that a reason is still all there on a narrow terminal, under
//! itself.
//!
//! A row of more cells than a name and its value is refused by the
//! compiler outside a table:
//!
//! ```compile_fail
//! let mut summary = atomos_output::Summary::new("Plan");
//! summary.row(["1.", "d2cc0431b5c1", "5 min"]);
//! ```
//!
//! and taken in one whose columns are named, the one difference:
//!
//! ```
//! let mut summary = atomos_output::Summary::new("Plan");
//! summary.table(["Step", "Cache key", "Time limit"]).row(["1.", "d2cc0431b5c1", "5 min"]);
//! ```
//!
//! **Nothing is cut** (decision 0028, 2026-12-13): a cell wraps at its spaces
//! and never inside a word. "Crowd" is measured in lines (decision 0028,
//! 2026-12-28): the columns before the last are as wide as their widest
//! cells wherever the table then takes fewer lines than with the room
//! shared; where it does not, the room is shared by need -- no column more
//! than a third of it, and all of them no more than leaves the last a
//! third -- and never wider for one long word. A cell
//! with a word wider than its column -- a path, most often -- is set on
//! lines of its own, from the frame's left edge across its whole width,
//! between the cells before it and those after it; and a word wider than
//! even that runs past the frame's right edge, whole. No line of the frame
//! is empty, and within a cell words are one space apart: two spaces or more
//! are always the gap between two columns.
//!
//! A **block** is lines to copy -- a command a `Next` section tells a person
//! to run, under the line that says what it does ([`Summary::block`]): a
//! [`Verbatim`](crate::Verbatim) laid out as it is, a step in, never wrapped
//! and never cut, a line wider than the frame past its right edge whole.

use atomos_terminal_text::{Margins, widest_word, wrap};

use crate::look::{self, Look};

/// What a command did, laid out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    title: String,
    sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Section {
    heading: Option<String>,
    /// The names of its columns, where it is a table.
    columns: Option<Vec<String>>,
    rows: Vec<Row>,
}

/// One row of a section.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Row {
    /// Cells laid out in its columns and wrapped in them: a line's one, a
    /// list's name and value, a table's cell for each column.
    Cells(Vec<String>),
    /// Lines to copy, laid out as they are ([`Summary::block`]).
    Block(Vec<String>),
}

impl Row {
    /// Its cells; none for a block, which is in no column.
    fn cells(&self) -> Option<&[String]> {
        match self {
            Self::Cells(cells) => Some(cells),
            Self::Block(_) => None,
        }
    }
}

/// A table of a [`Summary`], its columns named: each row is a cell for
/// every column ([`Summary::table`]).
#[derive(Debug)]
pub struct Table<'a, const COLUMNS: usize> {
    section: &'a mut Section,
}

impl<const COLUMNS: usize> Table<'_, COLUMNS> {
    /// A row: a cell for each column, left to right.
    pub fn row<C: Into<String>>(&mut self, cells: [C; COLUMNS]) -> &mut Self {
        self.section.rows.push(Row::Cells(cells.map(cell).to_vec()));
        self
    }

    /// A line of its own across the table, between its rows: what the rows
    /// under it are of -- a flow above its cells -- where it is too long to
    /// be a column of its own beside them.
    pub fn line(&mut self, text: impl Into<String>) -> &mut Self {
        self.section.rows.push(Row::Cells(vec![cell(text)]));
        self
    }
}

/// The gap between two columns.
const GAP: usize = 2;

/// The summary as a log has it: in its frame, plain, a log's width
/// wide -- what a test's message and a record show of one.
impl std::fmt::Display for Summary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.framed(Look::plain(), look::PLAIN_WIDTH))
    }
}

impl Summary {
    /// A summary under a title: `Build complete`, escaped as every text of
    /// it is.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: crate::escaped(title.into()),
            sections: vec![Section::default()],
        }
    }

    /// A row of the list in the section begun last: a name and its value.
    /// After a table, a section of its own: a list is never laid under a
    /// table's columns.
    pub fn row<C: Into<String>>(&mut self, [name, value]: [C; 2]) -> &mut Self {
        self.listed()
            .rows
            .push(Row::Cells(vec![cell(name), cell(value)]));
        self
    }

    /// A line of its own in the section begun last, across its columns:
    /// what stands in a section where it has no rows to show, or a text
    /// that is not a name and its value. After a table, a section of its
    /// own, as a row is ([`Table::line`] is a line within a table).
    pub fn line(&mut self, text: impl Into<String>) -> &mut Self {
        self.listed().rows.push(Row::Cells(vec![cell(text)]));
        self
    }

    /// Lines to copy -- a command, most often, under the line that says
    /// what it does -- in the section begun last, as they are: escaped,
    /// and else never wrapped, never re-spaced and never cut, a step in
    /// from the frame's text. A line wider than the frame runs past its
    /// right edge whole (decision 0028, 2026-12-13): a command is there to
    /// be copied, and one broken in the middle is another command. After a
    /// table, a section of its own, as a row is.
    pub fn block(&mut self, block: &crate::Verbatim) -> &mut Self {
        self.listed()
            .rows
            .push(Row::Block(block.escaped().lines().to_vec()));
        self
    }

    /// The section a list's row goes in: the one begun last, unless that
    /// is a table, and then a new one.
    fn listed(&mut self) -> &mut Section {
        if self
            .sections
            .last()
            .is_some_and(|section| section.columns.is_some())
        {
            self.sections.push(Section::default());
        }
        self.last()
    }

    /// A new section, under a heading of its own.
    pub fn section(&mut self, heading: impl Into<String>) -> &mut Self {
        self.sections.push(Section {
            heading: Some(crate::escaped(heading.into())),
            ..Section::default()
        });
        self
    }

    /// A table, its columns named by `columns` in sentence case: in the
    /// section begun last where nothing is in it yet -- under its heading,
    /// or under the title -- and else in a new one.
    pub fn table<const COLUMNS: usize>(&mut self, columns: [&str; COLUMNS]) -> Table<'_, COLUMNS> {
        if self
            .sections
            .last()
            .is_none_or(|section| !section.rows.is_empty() || section.columns.is_some())
        {
            self.sections.push(Section::default());
        }
        let section = self.last();
        section.columns = Some(columns.map(cell).to_vec());
        Table { section }
    }

    /// A summary of `rows`, each of as many cells as the first: a line each
    /// where that is one, a list where it is two, and a table whose columns
    /// are named by their places where it is more -- what a property test
    /// lays out over any number of columns.
    #[cfg(test)]
    pub(crate) fn laid(title: &str, rows: &[Vec<String>]) -> Self {
        let mut summary = Self::new(title);
        let columns = rows.first().map_or(0, Vec::len);
        let section = summary.last();
        if columns > 2 {
            section.columns = Some(
                (1..=columns)
                    .map(|place| format!("column {place}"))
                    .collect(),
            );
        }
        section.rows.extend(
            rows.iter()
                .map(|row| Row::Cells(row.iter().map(cell).collect())),
        );
        summary
    }

    /// The section begun last.
    fn last(&mut self) -> &mut Section {
        // A summary is made with a section, and never loses one: this
        // begins one only where there were none.
        let none = self.sections.is_empty();
        self.sections.extend(none.then(Section::default));
        let last = self.sections.len() - 1;
        &mut self.sections[last]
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
            for line in section.laid_out(look, inner) {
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
    /// How many columns its widest row has, its columns' names counted.
    fn columns(&self) -> usize {
        self.columns
            .iter()
            .map(Vec::as_slice)
            .chain(self.rows.iter().filter_map(Row::cells))
            .map(<[String]>::len)
            .max()
            .unwrap_or(0)
    }

    /// Each of its columns' names and each cell of its rows of more than
    /// one, with the column it is in and whether it is a column's name: what
    /// a column's width is asked by ([`asks`]).
    fn asking(&self) -> impl Iterator<Item = (usize, &str, bool)> {
        let headings = self.columns.iter().flat_map(|cells| {
            cells
                .iter()
                .enumerate()
                .map(|(column, name)| (column, name.as_str(), true))
        });
        let rows = self
            .rows
            .iter()
            .filter_map(Row::cells)
            .filter(|row| row.len() > 1)
            .flat_map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(column, cell)| (column, cell.as_str(), false))
            });
        headings.chain(rows)
    }

    /// The natural width of each column: what its widest cell asks.
    fn natural(&self, names: Names) -> Vec<usize> {
        let mut widths = vec![0; self.columns()];
        for (column, cell, name) in self.asking() {
            widths[column] = widths[column].max(asks(names, cell, name));
        }
        widths
    }

    /// Its columns' names and its rows laid out in `inner` columns, each
    /// column as wide as decision 0028 has it (2026-12-13, and 2026-12-28:
    /// "crowd" is measured in lines): those before the last as wide as
    /// their widest cell where that leaves the last what it needs, up to a
    /// third of the room; where it does not, the room for them -- all but
    /// what the last needs, up to a third -- shared by need, every column as
    /// wide as its widest cell up to one level and no column past a third of
    /// the room, the level as high as the room holds. A column is as wide as the widest of
    /// its cells whose words fit in what it is given: a cell with a wider
    /// word is set on lines of its own ([`row_laid_out`]) rather than
    /// widening its column for every row. The last takes the rest. A
    /// column's name counts whole where every column fits with it, and by its
    /// widest word where they do not: a name wraps in its column before any
    /// row is laid on more than one line (clarity round 17, A17-4).
    ///
    /// Where the columns before the last fit as wide as their widest cells
    /// and the last does not, those widths and the rest for the last are
    /// taken instead where they lay the rows on fewer lines: a long word of
    /// the last column -- a version, a hash -- is then set on lines of its
    /// own in its row alone, rather than every column sharing the room and
    /// many rows' cells being set apart. That is the fair share by need of
    /// A17-4: one line a row wherever the cells fit.
    ///
    /// Each set of widths weighed is laid out once, and the one taken is
    /// what is said: lines are counted by laying the rows out, and widths
    /// the same as another's are not laid out again.
    fn chosen(&self, inner: usize) -> Laid {
        let whole = self.natural(Names::Whole);
        // Its columns' names are all the two ask differently of: without
        // them, each column asks the same (the test
        // `without_names_a_column_asks_the_same_of_both`).
        let wrapped = if self.columns.is_some() {
            self.natural(Names::Wrapped)
        } else {
            whole.clone()
        };
        let shared = self.shared(inner, &whole, &wrapped);
        let natural = match (beside(&whole, inner), beside(&wrapped, inner)) {
            (Some(whole), Some(wrapped)) => {
                let whole = self.laid_at(whole, inner);
                if wrapped == whole.widths {
                    Some(whole)
                } else {
                    let wrapped = self.laid_at(wrapped, inner);
                    Some(if whole.lines.len() <= wrapped.lines.len() {
                        whole
                    } else {
                        wrapped
                    })
                }
            }
            (whole, wrapped) => whole.or(wrapped).map(|widths| self.laid_at(widths, inner)),
        };
        match natural {
            Some(natural) if natural.widths == shared => natural,
            Some(natural) => {
                let shared = self.laid_at(shared, inner);
                if natural.lines.len() < shared.lines.len() {
                    natural
                } else {
                    shared
                }
            }
            None => self.laid_at(shared, inner),
        }
    }

    /// Its columns' names and its rows as lines at `widths` in `inner`
    /// columns, plain: how many lines they take is how many there are.
    fn laid_at(&self, widths: Vec<usize>, inner: usize) -> Laid {
        let mut lines: Vec<String> = self
            .columns
            .iter()
            .flat_map(|names| row_laid_out(names, &widths, inner))
            .collect();
        let named = lines.len();
        lines.extend(self.rows.iter().flat_map(|row| {
            match row {
                Row::Cells(cells) => row_laid_out(cells, &widths, inner),
                Row::Block(lines) => lines
                    .iter()
                    .map(|line| [" ".repeat(look::STEP).as_str(), line].concat())
                    .collect(),
            }
        }));
        Laid {
            widths,
            named,
            lines,
        }
    }

    /// The widths of [`Section::chosen`] where the room is shared by need,
    /// its natural widths `whole` with its columns' names whole and
    /// `wrapped` with them wrapped.
    fn shared(&self, inner: usize, whole: &[usize], wrapped: &[usize]) -> Vec<usize> {
        let columns = self.columns();
        let available = inner.saturating_sub(GAP * columns.saturating_sub(1));
        let (names, natural) = if whole.iter().sum::<usize>() <= available {
            (Names::Whole, whole)
        } else {
            (Names::Wrapped, wrapped)
        };
        let Some((last, before)) = natural.split_last() else {
            return Vec::new();
        };
        let third = available.div_ceil(3);
        let room = available.saturating_sub((*last).min(third));
        let level = fill(before, room, third);
        let mut widths: Vec<usize> = before
            .iter()
            .enumerate()
            .map(|(column, natural)| self.held(names, column, (*natural).min(level)).max(1))
            .collect();
        let used: usize = widths.iter().sum();
        widths.push(available.saturating_sub(used).max(1));
        widths
    }

    /// How wide `column` has to be for every cell of it whose words fit in
    /// `share`, wrapped in no more than that.
    fn held(&self, names: Names, column: usize, share: usize) -> usize {
        self.asking()
            .filter(|(of, cell, _)| *of == column && widest_word(cell) <= share)
            .map(|(_, cell, name)| asks(names, cell, name).min(share))
            .max()
            .unwrap_or(0)
    }

    /// Its rows as lines of `inner` columns, but for a word wider than that:
    /// its columns' names first, in the look of a title.
    fn laid_out(&self, look: Look, inner: usize) -> Vec<String> {
        let Laid { named, lines, .. } = self.chosen(inner);
        lines
            .into_iter()
            .enumerate()
            .map(|(at, line)| if at < named { look.strong(&line) } else { line })
            .collect()
    }
}

/// A section laid out at a set of widths ([`Section::laid_at`]).
struct Laid {
    /// The width of each column.
    widths: Vec<usize>,
    /// How many of its lines are its columns' names, first.
    named: usize,
    /// Its lines, plain.
    lines: Vec<String>,
}

/// How a column's name asks for room: whole where every column fits as wide
/// as its widest cell with it, wrapped at its spaces where they do not.
#[derive(Clone, Copy)]
enum Names {
    Whole,
    Wrapped,
}

/// How wide `cell` asks its column to be: a row's cell as wide as it is, a
/// column's `name` as wide as it is where `names` is [`Names::Whole`] and
/// as its widest word where it is [`Names::Wrapped`] -- a name wraps in its
/// column before a row is laid on more than one line.
fn asks(names: Names, cell: &str, name: bool) -> usize {
    if name && matches!(names, Names::Wrapped) {
        widest_word(cell)
    } else {
        look::width(cell)
    }
}

/// The columns before the last as wide as their `natural` widths, and the
/// rest of `inner` for the last -- where they leave it any.
fn beside(natural: &[usize], inner: usize) -> Option<Vec<usize>> {
    let (_, before) = natural.split_last()?;
    let available = inner.saturating_sub(GAP * natural.len().saturating_sub(1));
    let mut widths: Vec<usize> = before.iter().map(|width| (*width).max(1)).collect();
    let taken: usize = widths.iter().sum();
    let rest = available.checked_sub(taken).filter(|rest| *rest > 0)?;
    widths.push(rest);
    Some(widths)
}

/// The level up to which columns of the widths `needs` share `room` by
/// need: the widest need where every column fits as wide as its need; and
/// where they do not, the highest level at which every column as wide as its
/// need up to it fits, no column past `cap`.
fn fill(needs: &[usize], room: usize, cap: usize) -> usize {
    let mut sorted = needs.to_vec();
    sorted.sort_unstable();
    let mut left = room;
    for (taken, need) in sorted.iter().enumerate() {
        let sharing = sorted.len() - taken;
        let even = left / sharing;
        if *need > even {
            return even.min(cap);
        }
        left -= need;
    }
    sorted.last().copied().unwrap_or(0)
}

/// One row as its lines, in reading order: its cells side by side, each
/// wrapped in its column at its spaces; a row of one cell across the
/// frame's whole width; and a cell with a word wider than its column -- a
/// path, most often, or a long name before the last column -- on lines of
/// its own between the cells before it and those after it, from the frame's
/// left edge and across its whole width, where it has the most room there
/// is. A word wider than even that runs past the frame's right edge, whole.
fn row_laid_out(row: &[String], widths: &[usize], inner: usize) -> Vec<String> {
    let mut lines = Vec::new();
    if let [alone] = row {
        lines.extend(wrap(alone, inner, Margins::default()));
    } else {
        let mut beside: Vec<(usize, &str)> = Vec::new();
        for (column, cell) in row.iter().enumerate() {
            if widest_word(cell) <= widths[column] {
                beside.push((column, cell));
            } else {
                lines.extend(side_by_side(&std::mem::take(&mut beside), widths));
                lines.extend(wrap(cell, inner, Margins::default()));
            }
        }
        lines.extend(side_by_side(&beside, widths));
    }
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
        .map(|&(column, cell)| (column, wrap(cell, widths[column], Margins::default())))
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

/// A cell, escaped, as the frame says it: its words one space apart, its
/// lines as it broke them. Two spaces or more are the gap between two
/// columns and never inside one, so that a person -- or a test -- reads
/// where a cell ends.
fn cell(text: impl Into<String>) -> String {
    crate::escaped(text.into())
        .split('\n')
        .map(|line| {
            // Only the space itself: a no-break space holds what it joins
            // together (03-quantities' number and unit).
            line.split(' ')
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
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

#[cfg(test)]
mod tests {
    use super::{Names, Section, Summary, beside, fill};
    use crate::look::Look;

    /// Technique: partition (needs that all fit; one that does not, shared
    /// down to an even level; a cap below the level). Oracle: specification
    /// (decision 0028: shared by need, no column past a third).
    #[test]
    fn the_room_is_shared_by_need() {
        assert_eq!(
            fill(&[3, 5, 8], 20, 30),
            8,
            "all fit: as wide as the widest"
        );
        assert_eq!(
            fill(&[3, 5, 30], 20, 30),
            12,
            "the small ones whole, the rest even"
        );
        assert_eq!(fill(&[10, 10, 10], 18, 30), 6);
        assert_eq!(fill(&[3, 5, 30], 40, 10), 30, "all fit: no cap");
        assert_eq!(fill(&[3, 5, 30], 20, 10), 10, "shared: never past the cap");
        assert_eq!(fill(&[], 40, 10), 0);
    }

    /// The lines of `section` laid out at the natural widths of its
    /// columns' names whole and wrapped and at the widths shared by need,
    /// each with its widths, as [`Section::chosen`] weighs them.
    fn weighed(section: &Section, inner: usize) -> [(Vec<usize>, usize); 3] {
        let whole = section.natural(Names::Whole);
        let wrapped = section.natural(Names::Wrapped);
        let shared = section.shared(inner, &whole, &wrapped);
        [
            beside(&whole, inner).expect("whole"),
            beside(&wrapped, inner).expect("wrapped"),
            shared,
        ]
        .map(|widths| {
            let lines = section.laid_at(widths.clone(), inner).lines.len();
            (widths, lines)
        })
    }

    /// A line inside a frame twenty-four wide, holding `text`.
    fn inside(text: &str) -> String {
        format!("\u{2502} {text:<20} \u{2502}")
    }

    /// The table of a summary with `names` and `row`, its one section.
    fn table(names: [&str; 2], row: [&str; 2]) -> Summary {
        let mut summary = Summary::new("t");
        summary.table(names).row(row);
        summary
    }

    /// Where the columns' names whole and wrapped lay the table on as many
    /// lines, the names whole are taken -- and here, fewer than the widths
    /// shared by need, what is said. Technique: boundary (a tie in lines,
    /// the widths apart). Oracle: specification ([`Section::chosen`]: the
    /// name wraps only before a row would take more lines).
    #[test]
    fn on_a_tie_in_lines_the_names_are_kept_whole() {
        let summary = table(
            ["The whole name", "Why a third"],
            ["column breaks", "wraps in"],
        );
        let [(whole, by_whole), (wrapped, by_wrapped), (_, by_shared)] =
            weighed(&summary.sections[0], 20);
        assert_eq!(
            (whole.as_slice(), wrapped.as_slice()),
            ([14, 4].as_slice(), [13, 5].as_slice())
        );
        assert_eq!(
            (by_whole, by_wrapped, by_shared),
            (4, 4, 5),
            "a tie, then fewer"
        );
        let framed = summary.framed(Look::new(false), 24);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..5],
            [
                inside("The whole name"),
                inside("Why a third"),
                inside("column breaks"),
                inside("wraps in"),
            ],
            "the names whole, at 14 and 4: {framed}"
        );
    }

    /// Where the natural widths lay the table on as many lines as the
    /// widths shared by need, the shared ones are taken. Technique:
    /// boundary (a tie in lines, the widths apart). Oracle: specification
    /// ([`Section::chosen`]: the natural widths only where they take fewer
    /// lines).
    #[test]
    fn on_a_tie_in_lines_the_room_is_shared_by_need() {
        let summary = table(["Column a", "B"], ["ab", "one third a"]);
        let [(whole, by_whole), (_, by_wrapped), (shared, by_shared)] =
            weighed(&summary.sections[0], 20);
        assert_eq!(
            (whole.as_slice(), shared.as_slice()),
            ([8, 10].as_slice(), [6, 12].as_slice())
        );
        assert_eq!((by_whole, by_wrapped, by_shared), (3, 3, 3), "a tie");
        let framed = summary.framed(Look::new(false), 24);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..4],
            [
                inside("Column  B"),
                inside("a"),
                inside("ab      one third a"),
            ],
            "shared, at 6 and 12: {framed}"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A section whose columns nobody named asks the same of each
        /// column whether names would count whole or wrapped, which
        /// [`Section::chosen`] measures once for both. Technique: property
        /// over lists and lines of any cells. Oracle: the two measures.
        #[test]
        fn without_names_a_column_asks_the_same_of_both(
            rows in proptest::collection::vec(
                (
                    "[a-z/.-]{0,12}( [a-z/.-]{1,12}){0,3}",
                    proptest::option::of("[a-z/.-]{0,12}( [a-z/.-]{1,12}){0,3}"),
                ),
                0..6,
            ),
        ) {
            let mut summary = Summary::new("t");
            for (name, value) in &rows {
                match value {
                    Some(value) => summary.row([name, value]),
                    None => summary.line(name.as_str()),
                };
            }
            let section = &summary.sections[0];
            proptest::prop_assert!(section.columns.is_none());
            proptest::prop_assert_eq!(
                section.natural(Names::Whole),
                section.natural(Names::Wrapped)
            );
        }
    }

    /// Verifies: CLI-049. Technique: partition (a table without colour,
    /// one in colour, and one whose name wraps onto two lines). Oracle:
    /// specification (CLI-049 and [`Summary::table`]).
    ///
    /// A table's columns' names are its first line, laid as its rows are:
    /// that a table nobody named does not compile is the module's
    /// `compile_fail` doc test.
    #[test]
    fn a_table_names_its_columns_in_its_first_line() {
        let mut summary = Summary::new("Plan");
        summary.section("Steps");
        summary
            .table(["Step", "Cache key", "Time limit", "What it does"])
            .row(["1.", "d2cc0431b5c1", "5 min", "Lay the root filesystem"])
            .row(["2.", "0a1b2c3d4e5f", "1 min", "Set hostname: gw01"]);
        let framed = summary.framed(Look::new(false), 80);
        let lines: Vec<&str> = framed
            .lines()
            .map(|line| line.trim_end_matches(['\u{2502}', ' ']))
            .collect();
        assert_eq!(
            lines[2..5],
            [
                "\u{2502} Step  Cache key     Time limit  What it does",
                "\u{2502} 1.    d2cc0431b5c1  5 min       Lay the root filesystem",
                "\u{2502} 2.    0a1b2c3d4e5f  1 min       Set hostname: gw01",
            ],
            "{framed}"
        );
        let mut coloured = Summary::new("t");
        coloured
            .table(["Name", "Value", "Why"])
            .row(["a", "b", "c"]);
        let framed = coloured.framed(Look::new(true), 80);
        let lines: Vec<&str> = framed.lines().collect();
        assert!(
            lines[1].contains("\u{1b}[1mName  Value  Why\u{1b}[0m"),
            "the names in a title's look: {framed:?}"
        );
        assert!(
            lines[2].contains("a     b      c") && !lines[2].contains("\u{1b}[1m"),
            "a row in none: {framed:?}"
        );
        // A name wrapped onto two lines is a title on both, its row on
        // neither.
        let mut wrapped = Summary::new("t");
        wrapped.table(["Column a", "B"]).row(["ab", "one third a"]);
        let framed = wrapped.framed(Look::new(true), 24);
        let lines: Vec<&str> = framed.lines().collect();
        assert!(
            lines[1].contains("\u{1b}[1mColumn  B\u{1b}[0m")
                && lines[2].contains("\u{1b}[1ma\u{1b}[0m"),
            "both lines of the names in a title's look: {framed:?}"
        );
        assert!(
            lines[3].contains("ab      one third a") && !lines[3].contains("\u{1b}[1m"),
            "{framed:?}"
        );
    }

    /// Verifies: CLI-049. Technique: partition (the block refused and its
    /// compiling twin). Oracle: specification (CLI-049: a row of more than
    /// a name and its value compiles only in a table begun with its
    /// columns' names, the two blocks read from this file).
    ///
    /// The refused row and the one taken differ only in the table that
    /// names its columns: the `compile_fail` block of this module's
    /// documentation fails for that reason and no other (its twin
    /// compiles).
    #[test]
    fn the_refused_row_is_its_compiling_twin_but_for_the_columns_named() {
        let source = include_str!("summary.rs");
        let block = |fence: &str| {
            let start = source.find(fence).map_or(0, |at| at + fence.len());
            let end = source[start..]
                .find("//! ```")
                .map_or(start, |end| start + end);
            source[start..end].to_owned()
        };
        let refused = block("//! ```compile_fail\n");
        let taken = block("//! ```\n//! let mut summary");
        assert!(refused.contains("summary.row(["), "{refused}");
        assert_eq!(
            format!("//! let mut summary{taken}"),
            refused.replace(
                "summary.row([",
                "summary.table([\"Step\", \"Cache key\", \"Time limit\"]).row(["
            )
        );
        let mut summary = Summary::new("Plan");
        summary
            .table(["Step", "Cache key", "Time limit"])
            .row(["1.", "d2cc0431b5c1", "5 min"]);
        assert!(
            summary
                .framed(Look::new(false), 80)
                .contains("d2cc0431b5c1")
        );
    }

    /// The scan's table of vulnerabilities (clarity round 17, A17-4): eight
    /// columns, the second's name wider than any of its cells. Where its
    /// widest cells fit -- a log's hundred columns and a terminal of a
    /// hundred and twenty -- a row is a line, the name wrapping in its
    /// column; at eighty a cell wider than its share is set on a line of its
    /// own, and nothing is cut. Oracle: decision 0028 (2026-12-13) and the
    /// cells given.
    #[test]
    fn the_scan_s_table_is_one_line_a_row_wherever_its_widest_cells_fit() {
        let rows = [
            [
                "warning",
                "critical",
                "critical",
                "CVE-2026-98432",
                "linux",
                "no",
                "85.1%",
                "6.12.113-1",
            ],
            [
                "warning",
                "critical",
                "high",
                "CVE-2023-38408",
                "openssh",
                "2023-07-20",
                "13.9%",
                "1:9.2p1-2+deb12u1",
            ],
            [
                "note",
                "low",
                "negligible",
                "CVE-2025-1390",
                "libcap2",
                "no",
                "-",
                "not yet",
            ],
        ];
        let mut summary = Summary::new("Scan of gw");
        summary.section("Vulnerabilities");
        let mut table = summary.table([
            "Level",
            "Severity on the most exposed",
            "Rating",
            "Vulnerability",
            "Package",
            "Exploited",
            "EPSS",
            "Fixed in",
        ]);
        for row in rows {
            table.row(row);
        }
        for width in [crate::look::PLAIN_WIDTH, 120] {
            let framed = summary.framed(Look::new(false), width);
            let lines: Vec<&str> = framed.lines().collect();
            for row in rows {
                let at: Vec<&&str> = lines.iter().filter(|line| line.contains(row[3])).collect();
                assert_eq!(at.len(), 1, "{row:?} on one line at {width}:\n{framed}");
                for cell in row {
                    assert!(
                        at[0].contains(cell),
                        "{cell} beside the rest at {width}:\n{framed}"
                    );
                }
            }
            assert!(
                lines.iter().all(|line| crate::look::width(line) == width),
                "{framed}"
            );
        }
        let framed = summary.framed(Look::new(false), 80);
        for row in rows {
            for cell in row {
                assert!(
                    framed.lines().any(|line| line.contains(cell)),
                    "{cell} whole at eighty:\n{framed}"
                );
            }
        }
    }

    /// A version too long for the room the other columns leave the last
    /// sets its own row apart, and no other (A17-4): every other row stays
    /// one line, as wide as their cells, and the long one is whole on a line
    /// of its own. Technique: boundary (the columns before the last fit,
    /// the last's one word does not). Oracle: decision 0028 and the cells.
    #[test]
    fn a_long_word_of_the_last_column_sets_apart_its_own_row_alone() {
        let long = "1:1.3.dfsg+really1.3.1-1+deb13u1~bpo1";
        let rows = [
            [
                "warning",
                "critical",
                "critical",
                "CVE-2026-98432",
                "linux",
                "no",
                "85.1%",
                "6.12.113-1",
            ],
            [
                "warning",
                "critical",
                "high",
                "CVE-2025-49794",
                "zlib",
                "no",
                "0.2%",
                long,
            ],
            [
                "note",
                "low",
                "negligible",
                "CVE-2025-1390",
                "libcap2",
                "no",
                "-",
                "not yet",
            ],
        ];
        let mut summary = Summary::new("Scan of gw");
        let mut table = summary.table([
            "Level",
            "Severity on gw",
            "Rating",
            "Vulnerability",
            "Package",
            "Exploited",
            "EPSS",
            "Fixed in",
        ]);
        for row in rows {
            table.row(row);
        }
        let framed = summary.framed(Look::new(false), crate::look::PLAIN_WIDTH);
        let lines: Vec<&str> = framed.lines().collect();
        for row in [rows[0], rows[2]] {
            let at: Vec<&&str> = lines.iter().filter(|line| line.contains(row[3])).collect();
            assert_eq!(at.len(), 1, "{framed}");
            assert!(row.iter().all(|cell| at[0].contains(cell)), "{framed}");
        }
        let apart = lines
            .iter()
            .position(|line| line.contains(long))
            .expect("the long version whole");
        assert!(lines[apart - 1].contains("CVE-2025-49794"), "{framed}");
        assert!(!lines[apart - 1].contains(long), "{framed}");
    }

    /// A line of a table stands across it, above the rows it names, and
    /// widens no column: the protection matrix's flows (coretech-r33).
    /// Technique: partition (a line longer than every column, rows beneath
    /// it). Oracle: specification ([`super::Table::line`]).
    #[test]
    fn a_table_s_line_stands_across_it_and_widens_no_column() {
        let mut summary = Summary::new("Protection matrix of gw.atomos.yaml");
        summary
            .table(["Admission", "Isolation", "Decoys"])
            .line("C1 private: its other clients, which is longer than every column")
            .row(["M5.72", "run M5.74", "M5.128"])
            .line("C5 private: admin")
            .row(["M5.72", "-", "-"]);
        let framed = summary.framed(Look::new(false), 60);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..7],
            [
                "\u{2502} Admission  Isolation  Decoys                             \u{2502}",
                "\u{2502} C1 private: its other clients, which is longer than      \u{2502}",
                "\u{2502} every column                                             \u{2502}",
                "\u{2502} M5.72      run M5.74  M5.128                             \u{2502}",
                "\u{2502} C5 private: admin                                        \u{2502}",
                "\u{2502} M5.72      -          -                                  \u{2502}",
            ],
            "{framed}"
        );
    }

    /// A cell's no-break space stays one: a number and its unit are never
    /// parted, where the spaces around them are made one and broken at.
    /// Technique: boundary (a column narrower than the cell). Oracle:
    /// coretech-r20 (the one wrap breaks only at U+0020).
    #[test]
    fn a_cell_s_no_break_space_is_kept_and_never_broken_at() {
        let mut summary = Summary::new("Sizes");
        summary.row(["Size", "of   it 93.7\u{a0}MiB"]);
        let framed = summary.framed(Look::new(false), 24);
        assert!(framed.contains("93.7\u{a0}MiB"), "{framed}");
        assert!(framed.contains("Size  of it"), "{framed}");
    }

    /// Technique: partition (a table begun under the title, one under a
    /// heading, one after rows, a line alone, a row after a table).
    /// Oracle: specification ([`Summary::table`]: the section begun last
    /// while it is empty; [`Summary::row`]: never under a table's columns).
    #[test]
    fn a_table_takes_the_section_begun_last_while_it_is_empty() {
        let mut summary = Summary::new("Kept");
        summary.table(["Name", "Value", "Why"]).row(["a", "b", "c"]);
        summary.row(["key", "value"]);
        summary.table(["One", "Two", "Three"]).row(["x", "y", "z"]);
        summary
            .section("Notice")
            .line("a line of its own, across the frame");
        let framed = summary.framed(Look::new(false), 44);
        let lines: Vec<String> = framed
            .lines()
            .map(|line| line.trim_end_matches(['\u{2502}', ' ']).to_owned())
            .collect();
        assert_eq!(
            lines[1..lines.len() - 1],
            [
                "\u{2502} Name  Value  Why",
                "\u{2502} a     b      c",
                format!("\u{251c}{}\u{2524}", "\u{2500}".repeat(42)).as_str(),
                "\u{2502} key  value",
                format!("\u{251c}{}\u{2524}", "\u{2500}".repeat(42)).as_str(),
                "\u{2502} One  Two  Three",
                "\u{2502} x    y    z",
                format!("\u{251c}\u{2500} Notice {}\u{2524}", "\u{2500}".repeat(33)).as_str(),
                "\u{2502} a line of its own, across the frame",
            ],
            "{framed}"
        );
    }

    /// The review of outputforms, finding 2 (decision 0028,
    /// 2026-12-28) -- a command a `Next` section tells a person to run is a
    /// block, laid out as it is: never wrapped, its spaces kept, a step in,
    /// and past the frame's edge whole where it is wider. Technique:
    /// boundary -- the narrowest frame, one the command fits in, one it
    /// does not. Oracle: the command as given, on one line.
    #[test]
    fn a_block_is_laid_out_as_it_is_a_step_in_and_never_wrapped() {
        let command = "atomos admin add ada  --right owner --right builds";
        for width in [40, 60, 120] {
            let mut summary = Summary::new("Administrator asked for");
            summary.row(["Name", "ada"]);
            summary.section("Next");
            summary.line("An administrator runs this on the entry, once it is committed:");
            summary.block(&crate::Verbatim::new(&format!("{command}\n  and more\n")));
            let framed = summary.framed(Look::new(false), width);
            let lines: Vec<&str> = framed.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.contains("atomos admin"))
                .unwrap_or_else(|| panic!("the command:\n{framed}"));
            assert!(
                lines[at].starts_with(&format!("\u{2502}   {command}")),
                "{width}: whole, a step in, its two spaces kept:\n{framed}"
            );
            assert!(
                lines[at + 1].starts_with("\u{2502}     and more"),
                "{width}: its next line as given:\n{framed}"
            );
            let wide = crate::look::width(lines[at]);
            if command.len() + 6 <= width {
                assert_eq!(wide, width, "{width}: inside the frame:\n{framed}");
            } else {
                assert_eq!(
                    lines[at],
                    format!("\u{2502}   {command} \u{2502}"),
                    "{width}: past the frame's edge whole:\n{framed}"
                );
            }
        }
    }

    #[test]
    fn a_block_after_a_table_begins_a_section_of_its_own() {
        let mut summary = Summary::new("Kept");
        summary.table(["Name", "Value", "Why"]).row(["a", "b", "c"]);
        summary.block(&crate::Verbatim::new("atomos validate"));
        let framed = summary.framed(Look::new(false), 44);
        let lines: Vec<String> = framed
            .lines()
            .map(|line| line.trim_end_matches(['\u{2502}', ' ']).to_owned())
            .collect();
        assert_eq!(
            lines[1..lines.len() - 1],
            [
                "\u{2502} Name  Value  Why",
                "\u{2502} a     b      c",
                format!("\u{251c}{}\u{2524}", "\u{2500}".repeat(42)).as_str(),
                "\u{2502}   atomos validate",
            ],
            "{framed}"
        );
    }
}

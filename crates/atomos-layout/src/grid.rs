// SPDX-License-Identifier: Apache-2.0

//! GTK's grid (`gtkgridlayout.c`, GTK 4.18): children in cells that span
//! columns and rows. Each column is as wide as the widest child that lies
//! in it alone; a child spanning several columns that needs more adds the
//! lack to the columns it spans, to the expanding ones where there are
//! any. The columns share the grid's width as a box shares its line --
//! minimums, then naturals, then the expanding columns -- and the rows are
//! then measured at the widths their children were given, and share the
//! height alike. A row whose children have a baseline -- every child with
//! one, aligned to it or not, as GTK counts them -- is as tall as they
//! reach above and below it, and the baseline lies in the middle of the
//! room the row leaves; row 0's baseline is the grid's.
//!
//! The lines are counted from the first column and row any child lies in,
//! shown or not, as GTK counts them. A line no shown child lies in takes no
//! spacing, and no room but in a homogeneous grid's measure, as in GTK.

use crate::content::{largest, total};
use crate::distribution;
use crate::measure::{self, expands};
use crate::pass::{Child, Context};
use crate::{
    Axis, Baseline, Breakpoint, Cell, Direction, Extent, Grid, Height, NodeId, Rectangle, Size,
    Tree,
};

/// A column or a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Track {
    /// Its least and natural length.
    extent: Extent,
    /// How far its children aligned to a baseline reach above it and
    /// below it, at their least and natural lengths, where it has any.
    reach: Option<(Extent, Extent)>,
    /// Whether it takes a share of the room left.
    expand: bool,
    /// Whether no child lies in it.
    empty: bool,
    /// The length it is given.
    length: i32,
    /// Where it starts.
    position: i32,
}

/// A shown child, its first column and row counted from the grid's first
/// lines, and its spans, one at least.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    /// The child.
    node: NodeId,
    /// Its first column and row.
    first: [usize; 2],
    /// How many columns and rows it spans.
    span: [usize; 2],
}

impl Placed {
    /// Its first line and its span along `axis`.
    fn along(self, axis: Axis) -> (usize, usize) {
        match axis {
            Axis::Horizontal => (self.first[0], self.span[0]),
            Axis::Vertical => (self.first[1], self.span[1]),
        }
    }
}

/// The grid's shown children in their cells, and its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cells {
    /// The shown children.
    placed: Vec<Placed>,
    /// How many columns and rows the grid has, from the first any child
    /// lies in to the last.
    lines: [usize; 2],
    /// Whether the first row is row 0, whose baseline is the grid's.
    from_row_0: bool,
}

impl Cells {
    /// How many lines the grid has along `axis`.
    fn count(&self, axis: Axis) -> usize {
        match axis {
            Axis::Horizontal => self.lines[0],
            Axis::Vertical => self.lines[1],
        }
    }
}

/// The first column and row of `cell`, and its spans, one at least.
fn bounds(cell: Cell) -> ([usize; 2], [usize; 2]) {
    (
        [usize::from(cell.column), usize::from(cell.row)],
        [
            usize::from(cell.column_span.max(1)),
            usize::from(cell.row_span.max(1)),
        ],
    )
}

/// The grid's lines, from the first column and row any of its children
/// lies in, shown or not, to the last, and its shown children in them.
fn cells(tree: &Tree, children: &[NodeId], breakpoint: Option<Breakpoint>) -> Cells {
    let all: Vec<([usize; 2], [usize; 2])> = children
        .iter()
        .map(|&child| bounds(tree.slot(child).item.cell))
        .collect();
    let low = [0, 1].map(|axis| all.iter().map(|(first, _)| first[axis]).min().unwrap_or(0));
    let high = [0, 1].map(|axis| {
        all.iter()
            .map(|(first, span)| first[axis] + span[axis])
            .max()
            .unwrap_or(0)
    });
    let placed = measure::shown(tree, children, breakpoint)
        .into_iter()
        .map(|node| {
            let (first, span) = bounds(tree.slot(node).item.cell);
            Placed {
                node,
                first: [first[0] - low[0], first[1] - low[1]],
                span,
            }
        })
        .collect();
    Cells {
        placed,
        lines: [high[0] - low[0], high[1] - low[1]],
        from_row_0: low[1] == 0,
    }
}

/// The grid's lines along `axis`, their requests made: their lengths at
/// `widths` -- each child's width, for the rows -- and with them their
/// expansion and whether they are empty, as GTK's grid requests them:
/// the children of one line, the lines made homogeneous, the children
/// spanning lines, and homogeneous again.
fn request(
    tree: &mut Tree,
    grid: &Grid,
    cells: &Cells,
    breakpoint: Option<Breakpoint>,
    axis: Axis,
    widths: Option<&[i32]>,
) -> Vec<Track> {
    let placed = cells.placed.as_slice();
    let count = cells.count(axis);
    let mut tracks = vec![
        Track {
            empty: true,
            ..Track::default()
        };
        count
    ];
    let measures: Vec<Height> = placed
        .iter()
        .enumerate()
        .map(|(index, placed)| match axis {
            Axis::Horizontal => Height::new(measure::width(tree, placed.node, breakpoint)),
            Axis::Vertical => {
                let width = widths
                    .and_then(|widths| widths.get(index))
                    .copied()
                    .unwrap_or(0);
                measure::height(tree, placed.node, breakpoint, width)
            }
        })
        .collect();
    let expanding: Vec<bool> = placed
        .iter()
        .map(|placed| expands(tree, placed.node, axis, breakpoint))
        .collect();
    mark(&mut tracks, placed, &expanding, axis);
    let (spacing, homogeneous) = settings(grid, axis);
    single(&mut tracks, placed, &measures, axis);
    make_homogeneous(&mut tracks, homogeneous);
    spanning(&mut tracks, placed, &measures, axis, spacing, homogeneous);
    make_homogeneous(&mut tracks, homogeneous);
    tracks
}

/// Marks the lines a child lies in, and those that expand: a line with an
/// expanding child of its own, and every line of an expanding child that
/// spans lines none of which expands.
fn mark(tracks: &mut [Track], placed: &[Placed], expanding: &[bool], axis: Axis) {
    for (placed, &expands) in placed.iter().zip(expanding) {
        let (first, span) = placed.along(axis);
        for track in tracks.iter_mut().skip(first).take(span) {
            track.empty = false;
            if span == 1 && expands {
                track.expand = true;
            }
        }
    }
    let needed: Vec<(usize, usize)> = placed
        .iter()
        .zip(expanding)
        .filter(|(placed, expands)| **expands && placed.along(axis).1 > 1)
        .map(|(placed, _)| placed.along(axis))
        .filter(|&(first, span)| {
            !tracks
                .iter()
                .skip(first)
                .take(span)
                .any(|track| track.expand)
        })
        .collect();
    for (first, span) in needed {
        for track in tracks.iter_mut().skip(first).take(span) {
            track.expand = true;
        }
    }
}

/// Sizes each line by the children that lie in it alone: as long as the
/// longest, and, where children have a baseline, as long as they reach
/// above it and below it -- every child with a baseline counted, aligned
/// to it or not, as GTK's grid counts them.
fn single(tracks: &mut [Track], placed: &[Placed], measures: &[Height], axis: Axis) {
    for (placed, measured) in placed.iter().zip(measures) {
        let (first, span) = placed.along(axis);
        if span != 1 {
            continue;
        }
        // Every child's lines are among the grid's (`cells`).
        let track = &mut tracks[first];
        match measured.baseline {
            Some(baseline) => {
                // Each length its own greatest, as GTK keeps them: the
                // reaches are no extents whose natural follows the least.
                let (above, below) = track.reach.unwrap_or_default();
                track.reach = Some((
                    Extent {
                        minimum: above.minimum.max(baseline.minimum),
                        natural: above.natural.max(baseline.natural),
                    },
                    Extent {
                        minimum: below
                            .minimum
                            .max(measured.extent.minimum - baseline.minimum),
                        natural: below
                            .natural
                            .max(measured.extent.natural - baseline.natural),
                    },
                ));
            }
            None => {
                track.extent = Extent::new(
                    track.extent.minimum.max(measured.extent.minimum),
                    track.extent.natural.max(measured.extent.natural),
                );
            }
        }
    }
    for track in tracks {
        if let Some((mut above, mut below)) = track.reach {
            track.extent = Extent::new(
                track.extent.minimum.max(above.minimum + below.minimum),
                track.extent.natural.max(above.natural + below.natural),
            );
            // GTK centres the baseline in the line's own length, the half
            // below taken after the half above was added
            // (`grid_request_non_spanning`).
            above.minimum += (track.extent.minimum - (above.minimum + below.minimum)) / 2;
            below.minimum += (track.extent.minimum - (above.minimum + below.minimum)) / 2;
            above.natural += (track.extent.natural - (above.natural + below.natural)) / 2;
            below.natural += (track.extent.natural - (above.natural + below.natural)) / 2;
            track.reach = Some((above, below));
        }
    }
}

/// Lengthens the lines a child spans where they and the spacing between
/// them are shorter than it needs, its least and its natural length each.
fn spanning(
    tracks: &mut [Track],
    placed: &[Placed],
    measures: &[Height],
    axis: Axis,
    spacing: i32,
    homogeneous: bool,
) {
    for (placed, measured) in placed.iter().zip(measures) {
        let (first, span) = placed.along(axis);
        if span == 1 {
            continue;
        }
        let spaces = spacing.saturating_mul(i32::try_from(span - 1).unwrap_or(i32::MAX));
        let spanned: Vec<usize> = (first..first + span).collect();
        let lack = |tracks: &[Track], length: fn(&Extent) -> i32, needed: i32| {
            needed.saturating_sub(spaces).saturating_sub(total(
                spanned
                    .iter()
                    .filter_map(|&index| tracks.get(index))
                    .map(|track| length(&track.extent)),
            ))
        };
        let lack_minimum = lack(tracks, |extent| extent.minimum, measured.extent.minimum);
        add_lack(
            tracks,
            &spanned,
            homogeneous,
            measured.extent.minimum - spaces,
            lack_minimum,
            |extent| &mut extent.minimum,
        );
        let lack_natural = lack(tracks, |extent| extent.natural, measured.extent.natural);
        add_lack(
            tracks,
            &spanned,
            homogeneous,
            measured.extent.natural - spaces,
            lack_natural,
            |extent| &mut extent.natural,
        );
    }
    for track in tracks {
        track.extent = Extent::new(track.extent.minimum, track.extent.natural);
    }
}

/// Adds what a spanning child lacks, `lack`, to the lines it spans: to the
/// expanding ones, or to all where none expands, each an equal part of
/// what is left; or, in a homogeneous grid, raises every spanned line to
/// an equal part of the child's `whole`, rounded up.
fn add_lack(
    tracks: &mut [Track],
    spanned: &[usize],
    homogeneous: bool,
    whole: i32,
    lack: i32,
    length: impl Fn(&mut Extent) -> &mut i32,
) {
    if lack <= 0 {
        return;
    }
    let span = i32::try_from(spanned.len()).unwrap_or(i32::MAX);
    if homogeneous {
        let part = whole / span + i32::from(whole % span != 0);
        for &index in spanned {
            let at = length(&mut tracks[index].extent);
            *at = (*at).max(part);
        }
        return;
    }
    let expanding = spanned
        .iter()
        .filter(|&&index| tracks.get(index).is_some_and(|track| track.expand))
        .count();
    let all = expanding == 0;
    let mut takers = i32::try_from(if all { spanned.len() } else { expanding }).unwrap_or(1);
    let mut left = lack;
    for &index in spanned {
        let track = &mut tracks[index];
        if all || track.expand {
            let part = left / takers;
            *length(&mut track.extent) += part;
            left -= part;
            takers -= 1;
        }
    }
}

/// The spacing and homogeneity of the grid's lines along `axis`.
fn settings(grid: &Grid, axis: Axis) -> (i32, bool) {
    match axis {
        Axis::Horizontal => (grid.column_spacing, grid.column_homogeneous),
        Axis::Vertical => (grid.row_spacing, grid.row_homogeneous),
    }
}

/// Makes every line as long as the longest, where the grid says so.
fn make_homogeneous(tracks: &mut [Track], homogeneous: bool) {
    if !homogeneous {
        return;
    }
    let longest = largest(tracks.iter().map(|track| &track.extent));
    for track in tracks {
        track.extent = longest;
    }
}

/// The lines' extent: theirs and the spacing after every line a child
/// lies in but the last.
fn sum(tracks: &[Track], spacing: i32) -> Extent {
    let filled = tracks.iter().filter(|track| !track.empty).count();
    let spaces =
        spacing.saturating_mul(i32::try_from(filled.saturating_sub(1)).unwrap_or(i32::MAX));
    Extent::new(
        total(tracks.iter().map(|track| track.extent.minimum)).saturating_add(spaces),
        total(tracks.iter().map(|track| track.extent.natural)).saturating_add(spaces),
    )
}

/// Shares `room` among the lines a child lies in and sets where each
/// starts.
fn allocate(tracks: &mut [Track], spacing: i32, homogeneous: bool, room: i32) {
    let filled: Vec<usize> = (0..tracks.len())
        .filter(|&index| tracks.get(index).is_some_and(|track| !track.empty))
        .collect();
    let room = room - spacing * i32::try_from(filled.len().saturating_sub(1)).unwrap_or(i32::MAX);
    let shares = if homogeneous {
        distribution::equal(room, filled.len())
    } else {
        let extents: Vec<Extent> = filled
            .iter()
            .filter_map(|&index| tracks.get(index))
            .map(|track| track.extent)
            .collect();
        let expanding: Vec<bool> = filled
            .iter()
            .filter_map(|&index| tracks.get(index))
            .map(|track| track.expand)
            .collect();
        distribution::natural(room, &extents, &expanding)
    };
    for (&index, share) in filled.iter().zip(shares) {
        tracks[index].length = share;
    }
    let mut position = 0;
    for track in tracks {
        track.position = position;
        if !track.empty {
            position += track.length + spacing;
        }
    }
}

/// The length a child spanning `span` lines from `first` is given: from
/// the start of its first line to the end of its last.
fn spanned(tracks: &[Track], first: usize, span: usize) -> i32 {
    let start = tracks.get(first).map_or(0, |track| track.position);
    let end = tracks
        .iter()
        .skip(first)
        .take(span)
        .filter(|track| !track.empty)
        .map(|track| track.position + track.length)
        .max()
        .unwrap_or(start);
    end - start
}

/// The baseline a row sets its aligned children on, from its top: in the
/// middle of the room their least reaches leave.
fn row_baseline(track: &Track) -> Option<i32> {
    let (above, below) = track.reach?;
    Some(above.minimum + (track.length - above.minimum - below.minimum) / 2)
}

/// The grid's columns at `width`, and its rows requested at the widths
/// they give the children.
fn rows_at(
    tree: &mut Tree,
    grid: &Grid,
    cells: &Cells,
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> (Vec<Track>, Vec<Track>) {
    let mut columns = request(tree, grid, cells, breakpoint, Axis::Horizontal, None);
    allocate(
        &mut columns,
        grid.column_spacing,
        grid.column_homogeneous,
        width,
    );
    let widths: Vec<i32> = cells
        .placed
        .iter()
        .map(|placed| {
            let (first, span) = placed.along(Axis::Horizontal);
            spanned(&columns, first, span)
        })
        .collect();
    let rows = request(tree, grid, cells, breakpoint, Axis::Vertical, Some(&widths));
    (columns, rows)
}

/// The grid's least and natural width.
pub(crate) fn width(
    tree: &mut Tree,
    grid: &Grid,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let cells = cells(tree, children, breakpoint);
    let columns = request(tree, grid, &cells, breakpoint, Axis::Horizontal, None);
    sum(&columns, grid.column_spacing)
}

/// The grid's heights at `width`, and row 0's baseline its own where row 0
/// has one, as GTK's `baseline-row` is 0.
pub(crate) fn height(
    tree: &mut Tree,
    grid: &Grid,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let cells = cells(tree, children, breakpoint);
    let (_, rows) = rows_at(tree, grid, &cells, breakpoint, width);
    let extent = sum(&rows, grid.row_spacing);
    let baseline = rows
        .first()
        .filter(|_| cells.from_row_0)
        .and_then(|row| row.reach)
        .map(|(above, _)| Baseline {
            minimum: above.minimum,
            natural: above.natural,
        });
    Height { extent, baseline }
}

/// Lays the grid's shown children out in their cells, and returns row 0's
/// baseline.
pub(crate) fn arrange(
    tree: &mut Tree,
    grid: &Grid,
    nodes: &[NodeId],
    children: Vec<Child>,
    size: Size,
    context: Context,
) -> Option<i32> {
    let cells = cells(tree, nodes, context.breakpoint);
    let (columns, mut rows) = rows_at(tree, grid, &cells, context.breakpoint, size.width);
    allocate(
        &mut rows,
        grid.row_spacing,
        grid.row_homogeneous,
        size.height,
    );
    for (child, placed) in children.into_iter().zip(&cells.placed) {
        let (column, column_span) = placed.along(Axis::Horizontal);
        let (row, row_span) = placed.along(Axis::Vertical);
        let slot = Rectangle {
            x: columns.get(column).map_or(0, |track| track.position),
            y: rows.get(row).map_or(0, |track| track.position),
            width: spanned(&columns, column, column_span),
            height: spanned(&rows, row, row_span),
        };
        let slot = match context.direction {
            Direction::LeftToRight => slot,
            Direction::RightToLeft => slot.mirrored(size.width),
        };
        let baseline = if row_span == 1 {
            rows.get(row).and_then(row_baseline)
        } else {
            None
        };
        child.place(tree, slot, baseline, context);
    }
    let first = rows.first().filter(|_| cells.from_row_0)?;
    row_baseline(first).map(|baseline| first.position + baseline)
}

#[cfg(test)]
mod tests {
    use super::{Track, add_lack, allocate, spanned, sum};
    use crate::Extent;

    fn track(minimum: i32, natural: i32, expand: bool) -> Track {
        Track {
            extent: Extent::new(minimum, natural),
            expand,
            ..Track::default()
        }
    }

    #[test]
    fn a_spanning_child_s_lack_goes_to_the_expanding_lines_it_spans() {
        let mut tracks = [
            track(10, 10, false),
            track(10, 10, true),
            track(10, 10, true),
        ];
        add_lack(&mut tracks, &[0, 1, 2], false, 41, 11, |extent| {
            &mut extent.natural
        });
        let naturals: Vec<i32> = tracks.iter().map(|track| track.extent.natural).collect();
        assert_eq!(naturals, [10, 15, 16]);
    }

    #[test]
    fn a_spanning_child_s_lack_goes_to_every_line_where_none_expands() {
        let mut tracks = [track(10, 10, false), track(10, 10, false)];
        add_lack(&mut tracks, &[0, 1], false, 25, 5, |extent| {
            &mut extent.minimum
        });
        let minimums: Vec<i32> = tracks.iter().map(|track| track.extent.minimum).collect();
        assert_eq!(minimums, [12, 13]);
    }

    #[test]
    fn a_homogeneous_grid_raises_each_spanned_line_to_its_part_rounded_up() {
        let mut tracks = [track(10, 10, false), track(10, 10, false)];
        add_lack(&mut tracks, &[0, 1], true, 25, 5, |extent| {
            &mut extent.minimum
        });
        let minimums: Vec<i32> = tracks.iter().map(|track| track.extent.minimum).collect();
        assert_eq!(minimums, [13, 13]);
    }

    #[test]
    fn an_empty_line_takes_no_room_and_no_spacing() {
        let mut tracks = [
            track(10, 20, false),
            Track {
                empty: true,
                ..Track::default()
            },
            track(10, 20, false),
        ];
        assert_eq!(sum(&tracks, 5), Extent::new(25, 45));
        allocate(&mut tracks, 5, false, 45);
        let placed: Vec<(i32, i32)> = tracks
            .iter()
            .map(|track| (track.position, track.length))
            .collect();
        assert_eq!(placed, [(0, 20), (25, 0), (25, 20)]);
        assert_eq!(spanned(&tracks, 0, 3), 45);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! atomos-layout held to GTK's allocations, on its own display: each of
//! the apps' main layouts in `tests/fixtures/layout` -- the file it was
//! taken from named in its head -- is built by GTK, and a tree of
//! atomos-layout's made of the same boxes, grids, stacks, overlays, clamps
//! and flow boxes, whose leaves GTK measures. Both lay it out at the same
//! widths, and every node placed is where GTK put its widget: what
//! atomos-layout computes for itself -- how the room is shared and aligned
//! -- is GTK's to the pixel. Right to left, every node is GTK's
//! left-to-right place mirrored, which GTK's own right-to-left place is
//! but for a pixel each time it centres.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::picture;
use atomos_layout::{
    Adaptive, Alignment, Axis, Baseline, Cell, Clamp, Constraints, Container, Content, Direction,
    Expand, Extent, Grid, Height, Insets, Item, Linear, NodeId, Rectangle, Size, Stack, Tree, Wrap,
};

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_calculator_s_keypad_is_laid_out_as_gtk_lays_it_out",
            calculator_keypad,
        ),
        Test::new(
            "the_calculator_s_display_is_laid_out_as_gtk_lays_it_out",
            calculator_display,
        ),
        Test::new(
            "the_stopwatch_page_is_laid_out_as_gtk_lays_it_out",
            clocks_stopwatch,
        ),
        Test::new(
            "a_recent_file_s_row_is_laid_out_as_gtk_lays_it_out",
            text_editor_recent_row,
        ),
        Test::new(
            "the_processors_legend_is_laid_out_as_gtk_lays_it_out",
            system_monitor_legend,
        ),
        Test::new(
            "the_camera_s_viewfinder_and_controls_are_laid_out_as_gtk_lays_them_out",
            camera_viewfinder,
        ),
    ];
    Harness::new(tests)
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn calculator_keypad() {
    laid_out_as_gtk("calculator-keypad.ui");
}

fn calculator_display() {
    laid_out_as_gtk("calculator-display.ui");
}

fn clocks_stopwatch() {
    laid_out_as_gtk("clocks-stopwatch.ui");
}

fn text_editor_recent_row() {
    laid_out_as_gtk("text-editor-recent-row.ui");
}

fn system_monitor_legend() {
    laid_out_as_gtk("system-monitor-legend.ui");
}

fn camera_viewfinder() {
    laid_out_as_gtk("camera-viewfinder.ui");
}

/// The widths each layout is held to GTK's at, beside its own minimum and
/// natural width: the desktop's smallest and its breakpoints' edges, and a
/// wide window's.
const WIDTHS: [i32; 5] = [360, 400, 600, 720, 1280];

/// The fixture `file`'s widget `root`, built by GTK in a window of its
/// own, and laid out by atomos-layout: at each width it can take, in both
/// directions, its intrinsic sizes and every node placed are GTK's.
fn laid_out_as_gtk(file: &str) {
    let builder = gtk::Builder::new();
    builder
        .add_from_file(definition(file))
        .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    let root: gtk::Widget = builder
        .object("root")
        .unwrap_or_else(|| panic!("{file} has no widget named root"));
    let window = gtk::Window::builder().child(&root).build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut tree = Tree::new();
    let mut pairs = Vec::new();
    let node = mirrored(&mut tree, &root, &mut pairs);
    let (minimum, natural, _, _) = root.measure(gtk::Orientation::Horizontal, -1);
    assert_eq!(
        standing(tree.width(node)),
        Extent::new(minimum, natural),
        "{file}: the widths"
    );
    let mut widths: Vec<i32> = WIDTHS
        .into_iter()
        .chain([minimum, natural])
        .filter(|&width| width >= minimum)
        .collect();
    widths.sort_unstable();
    widths.dedup();
    for width in widths {
        let (low, high, _, _) = root.measure(gtk::Orientation::Vertical, width);
        assert_eq!(
            standing(tree.height(node, width)).extent,
            Extent::new(low, high),
            "{file}: the heights at the width {width}"
        );
        // GTK's allocation of the root holds its margin; atomos-layout lays
        // out the root's own size, without it.
        let own = Size::new(
            width - root.margin_start() - root.margin_end(),
            high - root.margin_top() - root.margin_bottom(),
        );
        let left = allocations(&pairs, &root, gtk::TextDirection::Ltr, width, high);
        standing(tree.layout(node, Constraints::exactly(own), Direction::LeftToRight));
        for ((widget, node), expected) in pairs.iter().zip(&left) {
            assert_eq!(
                standing(tree.bounds(*node)),
                *expected,
                "{file}: {widget:?} at the width {width}, left to right"
            );
        }
        // Right to left, every node is GTK's left-to-right place mirrored.
        // GTK's own right-to-left places are that mirror but for a pixel
        // each time it centres: it centres by the floor whichever way a
        // line reads, so that a widget centred in an odd room left lies a
        // pixel off the mirror, and one more for each centred widget it is
        // in -- which atomos-layout does not copy: it mirrors exactly.
        let right = allocations(&pairs, &root, gtk::TextDirection::Rtl, width, high);
        standing(tree.layout(node, Constraints::exactly(own), Direction::RightToLeft));
        for (((widget, node), gtk_left), gtk_right) in pairs.iter().zip(&left).zip(&right) {
            let place = format!("{file}: {widget:?} at the width {width}, right to left");
            let mirror = gtk_left.map(|rectangle| rectangle.mirrored(own.width));
            assert_eq!(standing(tree.bounds(*node)), mirror, "{place}");
            match (mirror, gtk_right) {
                (Some(mirror), Some(gtk_right)) => assert!(
                    (mirror.x - gtk_right.x).abs() <= centrings(widget, &root)
                        && (mirror.y, mirror.width, mirror.height)
                            == (gtk_right.y, gtk_right.width, gtk_right.height),
                    "{place}: GTK put it at {gtk_right:?}, the mirror is {mirror:?}"
                ),
                (mirror, gtk_right) => assert_eq!(mirror, *gtk_right, "{place}"),
            }
        }
    }
    window.destroy();
}

/// The interface definition `file` among this target's fixtures.
fn definition(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/layout")
        .join(file)
}

/// Where GTK puts each widget of `pairs` -- none where it is not drawn --
/// with every widget reading in `direction` and `root` given `width` by
/// `height`. A GTK widget reads its own direction, or the default, never
/// its parent's: every one is told, as the session tells a whole window
/// by the default.
fn allocations(
    pairs: &[(gtk::Widget, NodeId)],
    root: &gtk::Widget,
    direction: gtk::TextDirection,
    width: i32,
    height: i32,
) -> Vec<Option<Rectangle>> {
    for (widget, _) in pairs {
        widget.set_direction(direction);
    }
    root.allocate(width, height, -1, None);
    pairs
        .iter()
        .map(|(widget, _)| widget.is_drawable().then(|| allocated(widget, root)))
        .collect()
}

/// How many times GTK centres `widget` across, by the floor, on its way
/// down from `root`: each widget on the way centred in its room, or a
/// clamp's child.
fn centrings(widget: &gtk::Widget, root: &gtk::Widget) -> i32 {
    let mut count = 0;
    let mut current = Some(widget.clone());
    while let Some(widget) = current {
        if matches!(
            widget.halign(),
            gtk::Align::Center | gtk::Align::BaselineCenter
        ) {
            count += 1;
        }
        if widget.parent().and_downcast::<adw::Clamp>().is_some() {
            count += 1;
        }
        if &widget == root {
            break;
        }
        current = widget.parent();
    }
    count
}

/// Where GTK put `widget`, in `root`'s space, without its margin.
fn allocated(widget: &gtk::Widget, root: &gtk::Widget) -> Rectangle {
    let bounds = widget
        .compute_bounds(root)
        .unwrap_or_else(|| panic!("{widget:?} has no bounds in {root:?}"));
    Rectangle {
        x: whole(bounds.x()),
        y: whole(bounds.y()),
        width: whole(bounds.width()),
        height: whole(bounds.height()),
    }
}

/// A length GTK keeps as a float, in whole pixels, which its layouts
/// give out.
#[expect(
    clippy::cast_possible_truncation,
    reason = "GTK's allocations are whole pixels, a window's size far below i32's range"
)]
fn whole(length: f32) -> i32 {
    length.round() as i32
}

/// `widget` as a node of `tree`: a container whose layout atomos-layout
/// has as one of its own, its children with it, or a leaf GTK measures.
/// Every widget and its node are added to `pairs`.
fn mirrored(
    tree: &mut Tree,
    widget: &gtk::Widget,
    pairs: &mut Vec<(gtk::Widget, NodeId)>,
) -> NodeId {
    let node = match container(widget) {
        Some(container) => {
            let children: Vec<NodeId> = children(widget)
                .iter()
                .map(|child| mirrored(tree, child, pairs))
                .collect();
            standing(tree.container(container, item(widget, false), &children))
        }
        None => tree.leaf(Measured(widget.clone()), item(widget, true)),
    };
    pairs.push((widget.clone(), node));
    node
}

/// What `result` holds: every node the test names stands in its tree, so
/// that a refusal is a fault of the test, said whole.
fn standing<T>(result: Result<T, atomos_layout::Error>) -> T {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The widget's children, first to last.
fn children(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut children = Vec::new();
    let mut child = widget.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        children.push(widget);
    }
    children
}

/// The container `widget` lays out as, where atomos-layout has its layout:
/// a box, a grid, a stack, a clamp or a flow box. A stack is read by its
/// type's name and its properties: code names no stack's type
/// (`ci/owners.tsv`, rulebook R20.8).
fn container(widget: &gtk::Widget) -> Option<Container> {
    if let Some(linear) = widget.downcast_ref::<gtk::Box>() {
        assert_eq!(linear.baseline_position(), gtk::BaselinePosition::Center);
        return Some(Container::Box(Linear {
            axis: Adaptive::new(axis(linear.orientation())),
            spacing: linear.spacing(),
            homogeneous: linear.is_homogeneous(),
        }));
    }
    if let Some(grid) = widget.downcast_ref::<gtk::Grid>() {
        return Some(Container::Grid(Grid {
            column_spacing: i32::try_from(grid.column_spacing()).unwrap_or(i32::MAX),
            row_spacing: i32::try_from(grid.row_spacing()).unwrap_or(i32::MAX),
            column_homogeneous: grid.is_column_homogeneous(),
            row_homogeneous: grid.is_row_homogeneous(),
        }));
    }
    if widget.type_().name() == "GtkStack" {
        let homogeneous = widget.property::<bool>("hhomogeneous");
        assert_eq!(homogeneous, widget.property::<bool>("vhomogeneous"));
        let shown = widget.property::<Option<gtk::Widget>>("visible-child");
        let visible = children(widget)
            .iter()
            .position(|child| Some(child) == shown.as_ref())
            .unwrap_or(usize::MAX);
        return Some(Container::Stack(Stack {
            visible: Adaptive::new(visible),
            homogeneous,
        }));
    }
    if let Some(overlay) = widget.downcast_ref::<gtk::Overlay>() {
        // The main child first, the others over it, none of them measured
        // with it: the overlay atomos-layout has.
        assert_eq!(overlay.first_child(), overlay.child(), "{overlay:?}");
        return Some(Container::Overlay);
    }
    if let Some(clamp) = widget.downcast_ref::<adw::Clamp>() {
        return Some(Container::Clamp(Clamp {
            axis: axis(clamp.orientation()),
            maximum: clamp.maximum_size(),
            tightening_threshold: clamp.tightening_threshold(),
        }));
    }
    if let Some(flow) = widget.downcast_ref::<gtk::FlowBox>() {
        assert_eq!(flow.orientation(), gtk::Orientation::Horizontal);
        return Some(Container::Wrap(Wrap {
            item_spacing: i32::try_from(flow.column_spacing()).unwrap_or(i32::MAX),
            line_spacing: i32::try_from(flow.row_spacing()).unwrap_or(i32::MAX),
            minimum_per_line: u16::try_from(flow.min_children_per_line()).unwrap_or(u16::MAX),
            maximum_per_line: u16::try_from(flow.max_children_per_line()).unwrap_or(u16::MAX),
            homogeneous: flow.is_homogeneous(),
            item_alignment: alignment(flow.halign()),
            line_alignment: alignment(flow.valign()),
        }));
    }
    None
}

/// What `widget` tells its parent about itself. A leaf's expanding is what
/// GTK computes of it, and its margin and requested size are in what GTK
/// measures of it; a container's expanding where unsaid is atomos-layout's
/// to find from its children.
fn item(widget: &gtk::Widget, leaf: bool) -> Item {
    let expand = if leaf {
        Expand {
            horizontal: Some(widget.compute_expand(gtk::Orientation::Horizontal)),
            vertical: Some(widget.compute_expand(gtk::Orientation::Vertical)),
        }
    } else {
        Expand {
            horizontal: widget.is_hexpand_set().then(|| widget.hexpands()),
            vertical: widget.is_vexpand_set().then(|| widget.vexpands()),
        }
    };
    let (width, height) = widget.size_request();
    Item {
        horizontal: alignment(widget.halign()),
        vertical: alignment(widget.valign()),
        expand,
        margin: Insets {
            top: widget.margin_top(),
            end: widget.margin_end(),
            bottom: widget.margin_bottom(),
            start: widget.margin_start(),
        },
        request: if leaf {
            Size::default()
        } else {
            Size::new(width.max(0), height.max(0))
        },
        shown: Adaptive::new(widget.is_visible()),
        cell: cell(widget),
        ..Item::default()
    }
}

/// The cell of a grid's child, from its layout manager's record of it.
fn cell(widget: &gtk::Widget) -> Cell {
    let Some(grid) = widget.parent().and_downcast::<gtk::Grid>() else {
        return Cell::default();
    };
    let manager = grid
        .layout_manager()
        .unwrap_or_else(|| panic!("{grid:?} has no layout manager"));
    let child = manager
        .layout_child(widget)
        .downcast::<gtk::GridLayoutChild>()
        .unwrap_or_else(|child| panic!("{child:?} is no grid's record of a child"));
    let count = |value: i32| u16::try_from(value).unwrap_or_else(|_| panic!("{widget:?}: {value}"));
    Cell {
        column: count(child.column()),
        row: count(child.row()),
        column_span: count(child.column_span()),
        row_span: count(child.row_span()),
    }
}

fn axis(orientation: gtk::Orientation) -> Axis {
    match orientation {
        gtk::Orientation::Vertical => Axis::Vertical,
        _ => Axis::Horizontal,
    }
}

fn alignment(align: gtk::Align) -> Alignment {
    match align {
        gtk::Align::Start => Alignment::Start,
        gtk::Align::End => Alignment::End,
        gtk::Align::Center => Alignment::Centre,
        gtk::Align::BaselineFill => Alignment::BaselineFill,
        gtk::Align::BaselineCenter => Alignment::BaselineCentre,
        _ => Alignment::Fill,
    }
}

/// A leaf whose content GTK measures: its widget's sizes, less the margin
/// its parent adds, as text measuring will be (decision 0393).
#[derive(Debug)]
struct Measured(gtk::Widget);

impl Measured {
    /// The widget's margin across and down.
    fn margin(&self) -> (i32, i32) {
        (
            self.0.margin_start() + self.0.margin_end(),
            self.0.margin_top() + self.0.margin_bottom(),
        )
    }
}

impl Content for Measured {
    fn width(&self) -> Extent {
        let (minimum, natural, _, _) = self.0.measure(gtk::Orientation::Horizontal, -1);
        let (across, _) = self.margin();
        Extent::new(minimum - across, natural - across)
    }

    fn height(&self, width: i32) -> Height {
        let (across, down) = self.margin();
        let (minimum, natural, low, high) =
            self.0.measure(gtk::Orientation::Vertical, width + across);
        let height = Height::new(Extent::new(minimum - down, natural - down));
        if low < 0 || high < 0 {
            return height;
        }
        let top = self.0.margin_top();
        height.with_baseline(Baseline {
            minimum: low - top,
            natural: high - top,
        })
    }
}

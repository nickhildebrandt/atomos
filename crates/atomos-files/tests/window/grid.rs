// SPDX-License-Identifier: GPL-3.0-or-later

//! The grid as it lays out its items: the row's room shared between them
//! at every width of the window, whatever their number, each cell as wide
//! as its icon asks at every icon size, and a window resized pixel by
//! pixel over a folder of 10,000 files, every frame drawn and the
//! selection, the focus and the place kept.
//!
//! The places are read from the cells GTK lays out. What they are held to
//! is the layout GNOME Files 52.alpha has, written out here as its parts
//! give it: the cell's width (`src/nautilus-grid-cell.c`), the grid's
//! padding and the room between its columns (`src/resources/style.css`),
//! and the twenty columns at most (`src/nautilus-grid-view.c`), in GTK's
//! `GtkGridView`, which fits as many columns as the row holds and shares
//! the row's width between them.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::motion::Frames;
use atomos_desktop_testkit::{picture, warnings};
use atomos_files::grid_cell::{GridCell, ICON_SIZE, SIDE, width_for};
use atomos_files::item::Item;
use atomos_files::settings::{View, keys as setting};
use atomos_files::window::Window;
use atomos_files_model::listing::{Entry, Kind};
use atomos_files_model::location::Location;
use glib::translate::IntoGlib;

use super::{browser_of, drained, part, said, scratch, window_at};

/// The tests of this module.
pub(crate) fn grid_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_grid_shares_each_row_s_room_between_its_items_at_every_width",
            shared_at_every_width,
        ),
        Test::new(
            "the_grid_s_cell_is_as_wide_as_its_icon_asks_at_every_icon_size",
            cell_at_every_icon_size,
        ),
        Test::new(
            "the_grid_s_cell_lays_out_the_size_its_icon_is_given_alone",
            cell_of_an_icon_sized_alone,
        ),
        Test::new(
            "the_grid_resized_pixel_by_pixel_draws_every_frame_shared_and_keeps_the_selection_the_focus_and_the_place",
            resized_pixel_by_pixel,
        ),
    ]
}

/// The grid's padding on each side, in pixels: upstream's.
const PADDING: i32 = 18;

/// The room between two columns, in pixels: upstream's.
const SPACING: i32 = 6;

/// The padding of the widget each cell is held in, on each side.
const HOLDER_PADDING: i32 = 6;

/// The most columns the grid has: upstream's.
const MOST_COLUMNS: i32 = 20;

/// The width of a cell as the grid holds it: the cell and its holder's
/// padding.
const HELD: i32 = width_for(ICON_SIZE) + 2 * HOLDER_PADDING;

/// One cell as the grid lays it out: its item's name, and the place of
/// the widget it is held in, in the grid's coordinates.
#[derive(Debug, Clone, PartialEq)]
struct Placed {
    /// The item's name.
    name: String,
    /// Its left edge.
    x: f64,
    /// Its top edge.
    y: f64,
    /// Its width.
    width: f64,
    /// Its height.
    height: f64,
}

/// Every cell the grid lays out, by rows from the top, each row from the
/// left.
fn placed(grid: &gtk::GridView) -> Vec<Placed> {
    let mut found: Vec<Placed> =
        std::iter::successors(grid.first_child(), gtk::prelude::WidgetExt::next_sibling)
            .filter(|holder| holder.css_name() == "child" && holder.is_child_visible())
            .filter_map(|holder| {
                let cell = holder.first_child().and_downcast::<GridCell>()?;
                assert_eq!(
                    (holder.halign(), holder.valign()),
                    (gtk::Align::Center, gtk::Align::Start),
                    "the widget that holds {:?} stands centred at the top",
                    cell.item().map(|item| item.name())
                );
                let bounds = holder.compute_bounds(grid)?;
                Some(Placed {
                    name: cell.item().map_or_default(|item| item.name()),
                    x: f64::from(bounds.x()),
                    y: f64::from(bounds.y()),
                    width: f64::from(bounds.width()),
                    height: f64::from(bounds.height()),
                })
            })
            .collect();
    found.sort_by(|one, other| {
        (one.y, one.x)
            .partial_cmp(&(other.y, other.x))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    found
}

/// The first row of `cells`.
fn first_row(cells: &[Placed]) -> Vec<Placed> {
    let top = cells.first().map_or(0.0, |cell| cell.y);
    cells
        .iter()
        .filter(|cell| (cell.y - top).abs() < 0.5)
        .cloned()
        .collect()
}

/// What upstream's layout gives a grid whose content is `content` pixels
/// wide: the columns, and the left edge of each column's cell from the
/// content's left edge -- every column as wide as the row's width shared
/// between them (GTK's whole pixels, the remainder of the division left at
/// the row's end), and each cell in the middle of its column.
fn upstream(content: i32) -> (i32, Vec<f64>) {
    let columns = ((content + SPACING) / (HELD + SPACING)).clamp(1, MOST_COLUMNS);
    let column = (content + SPACING) / columns - SPACING;
    let lefts = (0..columns)
        .map(|index| f64::from((column + SPACING) * index + (column - HELD) / 2))
        .collect();
    (columns, lefts)
}

/// Holds the cells of `grid` to upstream's layout: every cell `HELD` wide,
/// as many columns as upstream fits, the first row's cells at upstream's
/// places, the room between neighbours the same all along the row, and
/// no more of the row's width left over at its end than GTK's division
/// leaves; `items` items fewer than a row stand in its first columns.
#[track_caller]
fn held_to_upstream(grid: &gtk::GridView, items: usize, at: &str) {
    let cells = placed(grid);
    assert!(!cells.is_empty(), "{at}: no cells");
    for cell in &cells {
        assert!(
            (cell.width - f64::from(HELD)).abs() < 0.5,
            "{at}: {cell:?} is not {HELD} wide"
        );
    }
    let content = grid.width();
    let room = grid
        .parent()
        .unwrap_or_else(|| panic!("{at}: the grid is in no scrolled window"))
        .width();
    assert_eq!(content + 2 * PADDING, room, "{at}: the grid's padding");
    let (columns, lefts) = upstream(content);
    let row = first_row(&cells);
    let shown = usize::try_from(columns).unwrap_or(0).min(items);
    assert_eq!(row.len(), shown, "{at}: {row:?} in {columns} columns");
    for (cell, left) in row.iter().zip(&lefts) {
        assert!(
            (cell.x - left).abs() <= 1.0,
            "{at}: {} at {}, upstream's place {left} (content {content}, {columns} columns)",
            cell.name,
            cell.x
        );
    }
    let gaps: Vec<f64> = row
        .windows(2)
        .map(|pair| pair[1].x - pair[0].x - pair[0].width)
        .collect();
    if let (Some(least), Some(most)) = (
        gaps.iter().copied().reduce(f64::min),
        gaps.iter().copied().reduce(f64::max),
    ) {
        assert!(most - least <= 1.0, "{at}: the gaps {gaps:?} differ");
    }
    if items >= usize::try_from(columns).unwrap_or(0) {
        let first = row.first().map_or(0.0, |cell| cell.x);
        let last = row.last().map_or(0.0, |cell| cell.x + cell.width);
        let after = f64::from(content) - last;
        assert!(
            after - first >= -1.0 && after - first < f64::from(columns) + 1.0,
            "{at}: {first} before the row, {after} after it: more than the division's remainder"
        );
    }
}

/// A folder of `count` folders, named `Folder 000` and on, in the grid of
/// a window with its sidebar, as a person first meets it.
fn grid_of(count: usize) -> (tempfile::TempDir, Window) {
    let folder = scratch("grid");
    for index in 0..count {
        std::fs::create_dir(folder.path().join(format!("Folder {index:03}")))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_at(Location::Folder(folder.path().to_path_buf()), |settings| {
        let _ = settings.set_enum(setting::VIEW, View::Grid.into_glib());
        let _ = settings.set_boolean(setting::SIDEBAR, true);
    });
    (folder, window)
}

/// Gives `window` `width` by `height` pixels and waits until it is drawn
/// and settled; the app's work for the first frame drawn at that width --
/// from the frame clock's `before-paint` to its `after-paint`: the update,
/// the layout, the snapshot and the rendering, as the test kit's frames
/// count it.
#[track_caller]
fn sized(window: &Window, width: i32, height: i32) -> Duration {
    let clock = window
        .frame_clock()
        .unwrap_or_else(|| panic!("the window has no frame clock"));
    let began = Rc::new(Cell::new(None));
    let work = Rc::new(Cell::new(None));
    let before = clock.connect_before_paint(glib::clone!(
        #[strong]
        began,
        move |_| began.set(Some(Instant::now()))
    ));
    let after = clock.connect_after_paint(glib::clone!(
        #[weak]
        window,
        #[strong]
        began,
        #[strong]
        work,
        move |_| {
            if work.get().is_none() && window.width() == width {
                work.set(began.get().map(|at: Instant| at.elapsed()));
            }
        }
    ));
    // What was logged before is another step's.
    let _ = warnings::taken();
    window.set_default_size(width, height);
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    clock.disconnect(before);
    clock.disconnect(after);
    assert_eq!(
        warnings::taken(),
        Vec::<String>::new(),
        "{width} by {height}: nothing is warned of"
    );
    work.get()
        .unwrap_or_else(|| panic!("no frame was drawn {width} pixels wide"))
}

/// One item, a few items fewer than a row, and rows of them, in windows
/// from the narrowest to the widest, every 23 pixels: upstream's layout at
/// every one.
///
/// Two spans of widths are left out, where the window is drawn wider than
/// it is given and libadwaita warns of it: from 401 to 501 pixels the
/// header's least is 502 (beside its path bar, seven buttons and the
/// window's controls; the compact breakpoint hides four of the buttons at
/// 400sp and below), and from 601 to 641 the sidebar beside it asks for
/// 642. Both are departures from R23.7, older than the grid and measured
/// with it; the grid's widths there are those it has between 502 and 600
/// as well. M22.397 mends them and widens these widths to every one.
fn shared_at_every_width() {
    for count in [1, 3, 8, 40] {
        let (_folder, window) = grid_of(count);
        let grid: gtk::GridView = part(&window, "grid");
        let widths = (360..=400)
            .step_by(20)
            .chain((502..=600).step_by(14))
            .chain((642..=1280).step_by(23));
        for width in widths {
            let _ = sized(&window, width, 600);
            held_to_upstream(&grid, count, &format!("{count} items at {width}"));
        }
        window.destroy();
    }
}

/// A cell at each of upstream's icon sizes, Small to Extra Large
/// (`NautilusGridIconSize`), with a name longer than three lines hold:
/// as wide as the icon and the room on both its sides, the icon in the
/// middle at the top, the name below it across the cell's width, cut
/// short in three lines.
fn cell_at_every_icon_size() {
    let name = "A name long enough to need more than the three lines a cell \
                gives it, even at the largest of the icon sizes, whose cell is \
                the widest of them all, and so cut short in its middle.txt";
    let folder = scratch("cell");
    let path = folder.path().join(name);
    std::fs::write(&path, "x").unwrap_or_else(|error| panic!("{}", said(&error)));
    let entry = Entry {
        name: name.into(),
        display_name: name.into(),
        kind: Kind::File,
        size: 1,
        modified: None,
        hidden: false,
    };
    let item = Item::new(&path, &entry, "text/plain", "", &super::clock());
    for size in [48, 64, 96, 168, 256] {
        let cell = GridCell::default();
        cell.set_icon_size(size);
        cell.set_item(Some(&item));
        // In a widget that is no grid's, which the cell leaves as it is;
        // in the middle of its room, as wide as it asks.
        let holder = gtk::Box::new(gtk::Orientation::Vertical, 0);
        cell.set_halign(gtk::Align::Center);
        holder.append(&cell);
        let window = gtk::Window::builder()
            .child(&holder)
            .default_width(600)
            .default_height(600)
            .build();
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            (holder.halign(), holder.valign()),
            (gtk::Align::Fill, gtk::Align::Fill),
            "the holder at {size}"
        );
        assert_eq!(cell.width(), width_for(size), "at {size}");
        let parts: Vec<gtk::Widget> =
            std::iter::successors(cell.first_child(), gtk::prelude::WidgetExt::next_sibling)
                .collect();
        let bounds = |widget: &gtk::Widget| {
            widget
                .compute_bounds(&cell)
                .unwrap_or_else(|| panic!("{} has no bounds", widget.type_()))
        };
        let icon = parts
            .iter()
            .find(|widget| widget.is::<atomos_files::icon::Icon>())
            .unwrap_or_else(|| panic!("no icon"));
        let label = parts
            .iter()
            .find_map(|widget| widget.downcast_ref::<gtk::Label>())
            .unwrap_or_else(|| panic!("no name"));
        let icon_bounds = bounds(icon);
        assert_eq!(
            [
                icon_bounds.x(),
                icon_bounds.y(),
                icon_bounds.width(),
                icon_bounds.height()
            ]
            .map(f64::from),
            [SIDE, 0, size, size].map(f64::from),
            "the icon at {size}"
        );
        let label_bounds = bounds(label.upcast_ref());
        assert_eq!(
            [label_bounds.x(), label_bounds.y(), label_bounds.width()].map(f64::from),
            [0, size + 6, width_for(size)].map(f64::from),
            "the name at {size}"
        );
        assert_eq!(label.label(), item.name());
        let layout = label.layout();
        assert!(
            layout.line_count() <= 3,
            "{} lines at {size}",
            layout.line_count()
        );
        assert!(
            layout.is_ellipsized(),
            "the name is not cut short at {size}"
        );
        window.destroy();
    }
}

/// A cell whose icon is given a size on the icon alone, not through the
/// cell -- a pixel larger than the cell's, and back: the cell is laid out
/// for the size the icon draws at, the icon given all the room it needs,
/// and GTK warns of nothing. The desktop's pattern check met this only by
/// the order it changes properties in (the train's tier run, 2026-12-25).
fn cell_of_an_icon_sized_alone() {
    let cell = GridCell::default();
    let icon = std::iter::successors(cell.first_child(), gtk::prelude::WidgetExt::next_sibling)
        .find_map(|widget| widget.downcast::<atomos_files::icon::Icon>().ok())
        .unwrap_or_else(|| panic!("no icon"));
    let holder = gtk::Box::new(gtk::Orientation::Vertical, 0);
    cell.set_halign(gtk::Align::Center);
    holder.append(&cell);
    let window = gtk::Window::builder()
        .child(&holder)
        .default_width(600)
        .default_height(600)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    for size in [ICON_SIZE + 1, ICON_SIZE] {
        // What was logged before is another step's.
        let _ = warnings::taken();
        icon.set_pixel_size(size);
        picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(
            warnings::taken(),
            Vec::<String>::new(),
            "at {size}: nothing is warned of"
        );
        assert_eq!(
            cell.icon_size(),
            ICON_SIZE,
            "the cell's own size, untouched"
        );
        assert_eq!(cell.width(), width_for(size), "the cell at {size}");
        assert_eq!(
            (icon.width(), icon.height()),
            (size, size),
            "the icon at {size}"
        );
    }
    window.destroy();
}

/// The window over a folder of 10,000 files, five of them selected and
/// the 5,000th focused and scrolled to, widened pixel by pixel from 900
/// to 1,100 and narrowed back: every step draws a frame at its size, laid
/// out as upstream lays it out, the selection and the focus unchanged and
/// the focused item in sight; and back at its first width, the grid
/// scrolled where it was. The frames' times are said, never bound here:
/// the headless display draws in software. Resize times on real hardware
/// are not claimed yet; M22.398 carries that claim to the laptop.
fn resized_pixel_by_pixel() {
    const COUNT: usize = 10_000;
    const FOCUSED: u32 = 5_000;
    let folder = scratch("tenthousand");
    for index in 0..COUNT {
        std::fs::write(folder.path().join(format!("file {index:05}.txt")), "")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let window = window_at(Location::Folder(folder.path().to_path_buf()), |settings| {
        let _ = settings.set_enum(setting::VIEW, View::Grid.into_glib());
        let _ = settings.set_boolean(setting::SIDEBAR, true);
    });
    assert_eq!(
        browser_of(&window).items().n_items(),
        u32::try_from(COUNT).unwrap_or(0)
    );
    let grid: gtk::GridView = part(&window, "grid");
    let _ = sized(&window, 900, 700);
    let chosen: Vec<std::path::PathBuf> = (FOCUSED..FOCUSED + 5)
        .map(|index| folder.path().join(format!("file {index:05}.txt")))
        .collect();
    window.select_paths(&chosen);
    grid.scroll_to(FOCUSED, gtk::ListScrollFlags::FOCUS, None);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let focused_name = format!("file {FOCUSED:05}.txt");
    let scrolled = grid
        .vadjustment()
        .unwrap_or_else(|| panic!("the grid scrolls nowhere"));
    let kept = |at: &str| {
        let mut selected = window.selected_paths();
        selected.sort();
        assert_eq!(selected, chosen, "{at}: the selection");
        let focus = gtk::prelude::RootExt::focus(&window)
            .and_then(|widget| widget.first_child())
            .and_downcast::<GridCell>()
            .and_then(|cell| cell.item())
            .map(|item| item.name());
        assert_eq!(
            focus.as_deref(),
            Some(focused_name.as_str()),
            "{at}: the focus"
        );
        let shown = placed(&grid)
            .into_iter()
            .find(|cell| cell.name == focused_name)
            .unwrap_or_else(|| panic!("{at}: the focused item is laid out nowhere"));
        let shown_in = 0.0..=f64::from(grid.height());
        assert!(
            shown_in.contains(&shown.y) && shown_in.contains(&(shown.y + shown.height)),
            "{at}: the focused item at {}..{}, outside the grid's {} pixels",
            shown.y,
            shown.y + shown.height,
            grid.height()
        );
    };
    kept("at first");
    let before = scrolled.value();
    let began = Instant::now();
    let mut times = Vec::new();
    let widths: Vec<i32> = (900..=1100).chain((900..1100).rev()).collect();
    for width in widths {
        times.push(sized(&window, width, 700));
        let at = format!("at {width}");
        assert_eq!(window.width(), width, "{at}: the window's width");
        held_to_upstream(&grid, COUNT, &at);
        kept(&at);
    }
    let row = placed(&grid).first().map_or(0.0, |cell| cell.height) + f64::from(SPACING);
    assert!(
        (scrolled.value() - before).abs() < row,
        "back at 900 the grid is scrolled to {}, from {before}: a row is {row}",
        scrolled.value()
    );
    said_frames(&Frames {
        work: times,
        span: began.elapsed(),
    });
    window.destroy();
}

/// Says the resize's frames: their number, and the app's work for them.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn said_frames(frames: &Frames) {
    eprintln!(
        "the grid resized pixel by pixel: {} frames in {:?}, the app's work per frame p50 {:?}, p95 {:?}, max {:?}",
        frames.work.len(),
        frames.span,
        frames.work_at::<50>(),
        frames.work_at::<95>(),
        frames.most_work()
    );
}

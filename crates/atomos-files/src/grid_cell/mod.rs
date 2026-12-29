// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-grid-cell.c`, `src/nautilus-grid-view.c`;
//! ported to Rust on GTK's grid view.
//!
//! The grid's cell: an item's icon over its name, as wide as its icon asks
//! and no wider, centred in its column -- so that a row's room is shared
//! between its items at every width of the window, the room between them
//! growing and shrinking as the window does (GNOME Files's
//! `src/nautilus-grid-cell.c`, and the `bind_cell` of
//! `src/nautilus-grid-view.c`). The window's template makes a cell for
//! each item of the grid.
//!
//! The grid itself is GTK's `GtkGridView`: it fits as many columns of the
//! cells' width as the row holds, at most twenty, and shares the row's
//! width between them; each cell stands in the middle of its column, and
//! items fewer than a row stand in the row's first columns, as upstream's
//! do. The grid's padding and the room between its columns are upstream's
//! too (`data/style.css`).

mod imp;

/// The grid's icons, in pixels: upstream's standard zoom level, Medium
/// (`NAUTILUS_GRID_ICON_SIZE_MEDIUM`). The other levels come with zoom.
pub const ICON_SIZE: i32 = 96;

/// The room on each side of a cell's icon, in pixels: upstream's
/// `EMBLEMS_BOX_WIDTH`, which it keeps for the emblems beside the icon.
pub const SIDE: i32 = 18;

/// The width of a cell whose icon is `icon_size` pixels, its padding
/// not counted: the icon and the room on each side of it.
#[must_use]
pub const fn width_for(icon_size: i32) -> i32 {
    SIDE + icon_size + SIDE
}

glib::wrapper! {
    /// An item's cell in the grid.
    pub struct GridCell(ObjectSubclass<imp::GridCell>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for GridCell {
    fn default() -> Self {
        glib::Object::new()
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-grid-cell.c`; ported to Rust.
//!
//! The grid cell's subclass: its measure and its allocation, GNOME Files's
//! `nautilus_grid_cell_measure` and
//! `nautilus_grid_cell_size_allocate`.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::{ICON_SIZE, SIDE, width_for};
use crate::icon::Icon;
use crate::item::Item;

/// Between the icon and the name, in pixels: upstream's `VERTICAL_PADDING`.
const BELOW_ICON: i32 = 6;

/// The grid cell's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/grid_cell.ui")]
#[properties(wrapper_type = super::GridCell)]
pub struct GridCell {
    /// The item shown.
    #[property(get, set = Self::set_item, explicit_notify, nullable)]
    pub(super) item: RefCell<Option<Item>>,
    /// The icon's size, in pixels, of which the cell's width follows.
    #[property(get, set = Self::set_icon_size, explicit_notify, minimum = 1, default = ICON_SIZE)]
    pub(super) icon_size: Cell<i32>,
    /// The item's icon.
    #[template_child]
    pub(super) icon: TemplateChild<Icon>,
    /// The item's name, below its icon.
    #[template_child]
    pub(super) label: TemplateChild<gtk::Label>,
}

impl Default for GridCell {
    /// Its icon at the grid's size from the first: the template's
    /// bindings read the size while it is built.
    fn default() -> Self {
        Self {
            item: RefCell::default(),
            icon_size: Cell::new(ICON_SIZE),
            icon: TemplateChild::default(),
            label: TemplateChild::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for GridCell {
    const NAME: &'static str = "AtomosFilesGridCell";
    type Type = super::GridCell;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        Icon::ensure_type();
        Item::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for GridCell {
    fn dispose(&self) {
        self.dispose_template();
    }
}

impl WidgetImpl for GridCell {
    /// Across, the icon's size and the room beside it on both sides, as
    /// much as it needs and no more, whatever the name: the grid's columns
    /// are measured by the widest cell, and every cell is as wide. Down,
    /// the icon, the gap below it, and the name wrapped at that width.
    fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
        let icon_size = self.drawn_size();
        let width = width_for(icon_size);
        // Every part is measured before it is allocated, as GTK asks.
        if orientation == gtk::Orientation::Horizontal {
            let _ = self.icon.measure(orientation, icon_size);
            let _ = self.label.measure(orientation, -1);
            return (width, width, -1, -1);
        }
        let _ = self.icon.measure(orientation, width - 2 * SIDE);
        let (minimum, natural, _, _) = self.label.measure(orientation, width);
        let above = icon_size + BELOW_ICON;
        (above + minimum, above + natural, -1, -1)
    }

    /// The icon at the top, centred in the width beside the room for
    /// upstream's emblems; the name below it, across the whole width.
    fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
        let icon_size = self.drawn_size();
        self.icon.size_allocate(
            &gtk::Allocation::new(SIDE, 0, width - 2 * SIDE, icon_size),
            -1,
        );
        let top = icon_size + BELOW_ICON;
        self.label
            .size_allocate(&gtk::Allocation::new(0, top, width, height - top), -1);
    }

    /// In a grid, the widget GTK holds the cell in -- which draws the
    /// item's selection and hover -- stands as wide as the cell, centred
    /// in its column and at the top of its row: stretched to its column,
    /// as GTK leaves it, its selection and hover would be as wide as the
    /// column, and no room would show between the items (upstream's
    /// `bind_cell`). It is reached once the cell is rooted: GTK binds an
    /// item before it puts the item's widget in the grid, and a reference
    /// taken to that widget then would take the one GTK holds it by. A
    /// widget that holds the cell elsewhere is left as it is.
    fn root(&self) {
        self.parent_root();
        let holder = self.obj().parent().filter(|holder| {
            holder
                .parent()
                .is_some_and(|grid| grid.is::<gtk::GridView>())
        });
        if let Some(holder) = holder {
            holder.set_halign(gtk::Align::Center);
            holder.set_valign(gtk::Align::Start);
        }
    }

    fn request_mode(&self) -> gtk::SizeRequestMode {
        gtk::SizeRequestMode::HeightForWidth
    }
}

impl GridCell {
    /// The size the icon draws at, in pixels: its own, which the template
    /// binds to the cell's `icon_size` -- so that the cell is measured and
    /// laid out for the icon it holds, also where the icon's size was set
    /// on the icon alone, and never gives it less room than it needs.
    fn drawn_size(&self) -> i32 {
        self.icon.pixel_size()
    }

    /// Shows `item`.
    fn set_item(&self, item: Option<Item>) {
        if *self.item.borrow() != item {
            self.item.replace(item);
            self.obj().notify_item();
        }
    }

    /// Draws the icon at `size` pixels, and the cell as wide as that asks.
    fn set_icon_size(&self, size: i32) {
        if self.icon_size.replace(size) != size {
            self.obj().queue_resize();
            self.obj().notify_icon_size();
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/page-view.vala`, `src/book-view.vala`; ported to Rust, the page
//! drawn by GTK's renderer from a reduced texture turned by the snapshot's transform.
//!
//! A page drawn (upstream's `PageView`, `src/page-view.vala`): the page's
//! picture turned by its rotation and fitted to the height the list gives
//! it, a border while it is selected, and its crop -- what is cut away
//! dimmed, the crop's edge drawn -- as upstream draws them. The page's
//! picture is drawn by GTK's renderer from the reduced texture, turned by
//! the snapshot's transform: nothing is decoded to draw it.
//!
//! A crop is dragged as upstream's is: from inside it, it moves; from
//! within a grip's width of an edge or a corner, those edges move. The
//! crop follows the pointer at once; when the drag ends, `crop-dragged`
//! says the crop as fractions of the page, which the window gives the
//! model, which holds it within the page.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::page_item::PageItem;

glib::wrapper! {
    /// A page drawn.
    pub struct PageView(ObjectSubclass<imp::PageView>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// How near an edge a drag must begin to move it, in logical pixels.
const GRIP: f64 = 12.0;

/// The smallest crop a drag leaves, a fraction of the page each way.
pub const SMALLEST: f64 = 0.02;

/// A crop's left, top, width and height, as fractions of the page.
pub type Fractions = (f64, f64, f64, f64);

/// The edge of one direction a drag of the crop moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    /// Neither edge.
    Neither,
    /// The left or top edge.
    Start,
    /// The right or bottom edge.
    End,
}

/// What a drag of the crop moves: an edge across, an edge down, or, with
/// neither, the whole crop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grip {
    /// The left or right edge.
    pub across: Edge,
    /// The top or bottom edge.
    pub down: Edge,
}

impl Grip {
    /// Whether it moves the whole crop: no edge alone.
    #[must_use]
    pub fn whole(self) -> bool {
        self.across == Edge::Neither && self.down == Edge::Neither
    }
}

/// The crop `start` dragged by `(dx, dy)` -- fractions of the page -- by
/// `grip`: moved whole, or its edges moved, held within the page and no
/// smaller than [`SMALLEST`].
#[must_use]
pub fn dragged(start: Fractions, grip: Grip, (dx, dy): (f64, f64)) -> Fractions {
    let (x, y, width, height) = start;
    if grip.whole() {
        // Bounds ordered by min and max, never by clamp, which panics on
        // a crop that is the page's whole width.
        return (
            (x + dx).min(1.0 - width).max(0.0),
            (y + dy).min(1.0 - height).max(0.0),
            width,
            height,
        );
    }
    let (left, right) = moved((x, x + width), grip.across, dx);
    let (top, bottom) = moved((y, y + height), grip.down, dy);
    (left, top, right - left, bottom - top)
}

/// The span `(start, end)` with its `edge` moved by `by`, held within the
/// page and no shorter than [`SMALLEST`].
fn moved((start, end): (f64, f64), edge: Edge, by: f64) -> (f64, f64) {
    match edge {
        Edge::Neither => (start, end),
        // A span already shorter than SMALLEST, by a draft or a turned crop,
        // keeps its length rather than growing past the page.
        Edge::Start => ((start + by).min(end - SMALLEST).max(0.0), end),
        Edge::End => (start, (end + by).max(start + SMALLEST).min(1.0)),
    }
}

impl Default for PageView {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl PageView {
    /// Draws `item`, or nothing.
    pub fn show(&self, item: Option<&PageItem>) {
        let imp = self.imp();
        let handlers = imp.handlers.take();
        if let Some(shown) = imp.item.replace(item.cloned()) {
            for handler in handlers {
                shown.disconnect(handler);
            }
        }
        if let Some(item) = item {
            let redraw = glib::clone!(
                #[weak(rename_to = view)]
                self,
                move |_: &PageItem, _: &glib::ParamSpec| {
                    view.queue_resize();
                }
            );
            imp.handlers
                .replace(vec![item.connect_notify_local(None, redraw)]);
        }
        self.queue_resize();
    }

    /// The page drawn.
    #[must_use]
    pub fn item(&self) -> Option<PageItem> {
        self.imp().item.borrow().clone()
    }

    /// Draws the page as the one selected, or not.
    pub fn set_selected(&self, selected: bool) {
        if self.imp().selected.replace(selected) != selected {
            self.queue_draw();
        }
    }

    /// Where the page is drawn in a widget of `width` by `height`: its left,
    /// top, width and height, fitted and centred.
    #[must_use]
    pub fn placed(&self, width: f64, height: f64) -> (f64, f64, f64, f64) {
        let (page_width, page_height) = self.shown_size().unwrap_or((210.0, 297.0));
        let scale = (width / page_width).min(height / page_height);
        let (shown_width, shown_height) = (page_width * scale, page_height * scale);
        (
            (width - shown_width) / 2.0,
            (height - shown_height) / 2.0,
            shown_width,
            shown_height,
        )
    }

    /// The grip a drag begun at `(x, y)` takes of the crop, none outside it.
    #[must_use]
    pub fn grip_at(&self, x: f64, y: f64) -> Option<Grip> {
        let item = self.imp().item.borrow().clone()?;
        if !item.has_crop() {
            return None;
        }
        let (left, top, width, height) =
            self.placed(f64::from(self.width()), f64::from(self.height()));
        let crop_left = left + item.crop_x() * width;
        let crop_top = top + item.crop_y() * height;
        let crop_right = crop_left + item.crop_width() * width;
        let crop_bottom = crop_top + item.crop_height() * height;
        let near = |at: f64, edge: f64| (at - edge).abs() <= GRIP;
        let within = |at: f64, from: f64, to: f64| at >= from - GRIP && at <= to + GRIP;
        if !within(x, crop_left, crop_right) || !within(y, crop_top, crop_bottom) {
            return None;
        }
        let edge = |at: f64, start: f64, end: f64| {
            if near(at, start) {
                Edge::Start
            } else if near(at, end) {
                Edge::End
            } else {
                Edge::Neither
            }
        };
        Some(Grip {
            across: edge(x, crop_left, crop_right),
            down: edge(y, crop_top, crop_bottom),
        })
    }

    /// Follows a drag of the crop: its grip taken where it begins, the crop
    /// shown as the pointer moves it, and said when it ends.
    fn add_drag(&self) {
        let drag = gtk::GestureDrag::new();
        drag.connect_drag_begin(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |gesture, x, y| {
                let imp = view.imp();
                let begun = view
                    .grip_at(x, y)
                    .zip(imp.item.borrow().as_ref().map(|item| {
                        (
                            item.crop_x(),
                            item.crop_y(),
                            item.crop_width(),
                            item.crop_height(),
                        )
                    }));
                imp.dragging.set(begun);
                if begun.is_some() {
                    gesture.set_state(gtk::EventSequenceState::Claimed);
                }
            }
        ));
        drag.connect_drag_update(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, dx, dy| view.drag_to(dx, dy)
        ));
        drag.connect_drag_end(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, dx, dy| {
                view.drag_to(dx, dy);
                if view.imp().dragging.take().is_some()
                    && let Some(item) = view.imp().item.borrow().clone()
                {
                    view.emit_by_name::<()>(
                        "crop-dragged",
                        &[
                            &item.crop_x(),
                            &item.crop_y(),
                            &item.crop_width(),
                            &item.crop_height(),
                        ],
                    );
                }
            }
        ));
        self.add_controller(drag);
    }

    /// Shows the crop of the drag under way moved by `(dx, dy)` pixels.
    pub fn drag_to(&self, dx: f64, dy: f64) {
        let imp = self.imp();
        let Some((grip, start)) = imp.dragging.get() else {
            return;
        };
        let Some(item) = imp.item.borrow().clone() else {
            return;
        };
        let (_, _, width, height) = self.placed(f64::from(self.width()), f64::from(self.height()));
        let (x, y, crop_width, crop_height) =
            dragged(start, grip, (dx / width.max(1.0), dy / height.max(1.0)));
        item.set_crop_x(x);
        item.set_crop_y(y);
        item.set_crop_width(crop_width);
        item.set_crop_height(crop_height);
    }

    /// The width and height of the page as shown, turned, in the
    /// texture's pixels; none before the picture came.
    fn shown_size(&self) -> Option<(f64, f64)> {
        let item = self.imp().item.borrow().clone()?;
        let texture = item.texture()?;
        let (width, height) = (f64::from(texture.width()), f64::from(texture.height()));
        Some(if item.rotation() % 180 == 90 {
            (height, width)
        } else {
            (width, height)
        })
    }
}

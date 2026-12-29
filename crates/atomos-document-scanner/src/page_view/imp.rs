// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/page-view.vala`, `src/book-view.vala`; ported to Rust as the page
//! view's GObject subclass, drawn by GTK's snapshot.
//!
//! The page view's subclass: its size and its drawing.

use std::cell::{Cell, RefCell};
use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gdk, graphene, gsk};

use crate::page_item::PageItem;

/// The width of a page whose picture has not come, against its height:
/// A4's.
const PORTRAIT: f64 = 210.0 / 297.0;

/// The width of the selection's border, in logical pixels.
const BORDER: f32 = 3.0;

/// The page view's subclass.
#[derive(Debug, Default)]
pub struct PageView {
    /// The page drawn.
    pub(super) item: RefCell<Option<PageItem>>,
    /// The handlers on its properties.
    pub(super) handlers: RefCell<Vec<glib::SignalHandlerId>>,
    /// Whether it is the page selected.
    pub(super) selected: Cell<bool>,
    /// The drag of the crop under way: what it moves, and the crop as it
    /// was when it began.
    pub(super) dragging: Cell<Option<(super::Grip, super::Fractions)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for PageView {
    const NAME: &'static str = "AtomosDocumentScannerPageView";
    type Type = super::PageView;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("page-view");
        class.set_accessible_role(gtk::AccessibleRole::Img);
    }
}

impl ObjectImpl for PageView {
    /// `crop-dragged`: a drag of the crop ended, the crop's left, top,
    /// width and height as fractions of the page as shown.
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: OnceLock<Vec<glib::subclass::Signal>> = OnceLock::new();
        SIGNALS.get_or_init(|| {
            vec![
                glib::subclass::Signal::builder("crop-dragged")
                    .param_types([f64::static_type(); 4])
                    .build(),
            ]
        })
    }

    fn constructed(&self) {
        self.parent_constructed();
        self.obj().add_drag();
    }
}

impl WidgetImpl for PageView {
    /// As wide as the page is at the height it is given; a page with no
    /// height given asks for a fifth of a screen's.
    fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
        let aspect = self
            .obj()
            .shown_size()
            .map_or(PORTRAIT, |(width, height)| width / height.max(1.0));
        let natural = match orientation {
            gtk::Orientation::Horizontal => {
                let height = if for_size > 0 { for_size } else { 200 };
                rounded(f64::from(height) * aspect)
            }
            _ => {
                if for_size > 0 {
                    rounded(f64::from(for_size) / aspect)
                } else {
                    200
                }
            }
        };
        // Across, the page asks for its whole width at the height given: a
        // list laid out sideways gives each row its minimum.
        let natural = natural.max(16);
        let minimum = if orientation == gtk::Orientation::Horizontal {
            natural
        } else {
            16
        };
        (minimum, natural, -1, -1)
    }

    fn request_mode(&self) -> gtk::SizeRequestMode {
        gtk::SizeRequestMode::WidthForHeight
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let widget = self.obj();
        let (width, height) = (f64::from(widget.width()), f64::from(widget.height()));
        let Some(item) = self.item.borrow().clone() else {
            return;
        };
        let (left, top, shown_width, shown_height) = widget.placed(width, height);
        let frame = rectangle(left, top, shown_width, shown_height);
        snapshot.append_color(&gdk::RGBA::WHITE, &frame);
        if let Some(texture) = item.texture() {
            snapshot.save();
            snapshot.translate(&graphene::Point::new(
                narrowed(left + shown_width / 2.0),
                narrowed(top + shown_height / 2.0),
            ));
            snapshot.rotate(narrowed(f64::from(item.rotation())));
            let (upright_width, upright_height) = if item.rotation() % 180 == 90 {
                (shown_height, shown_width)
            } else {
                (shown_width, shown_height)
            };
            snapshot.append_scaled_texture(
                &texture,
                gsk::ScalingFilter::Trilinear,
                &rectangle(
                    -upright_width / 2.0,
                    -upright_height / 2.0,
                    upright_width,
                    upright_height,
                ),
            );
            snapshot.restore();
        }
        if item.has_crop() {
            let crop = rectangle(
                left + item.crop_x() * shown_width,
                top + item.crop_y() * shown_height,
                item.crop_width() * shown_width,
                item.crop_height() * shown_height,
            );
            // What is cut away is dimmed, as upstream's page view dims it.
            let dimmed = gdk::RGBA::new(0.0, 0.0, 0.0, 0.4);
            snapshot.push_mask(gsk::MaskMode::InvertedAlpha);
            snapshot.append_color(&gdk::RGBA::BLACK, &crop);
            snapshot.pop();
            snapshot.append_color(&dimmed, &frame);
            snapshot.pop();
            let edge = gsk::RoundedRect::from_rect(crop, 0.0);
            snapshot.append_border(&edge, &[1.0; 4], &[gdk::RGBA::new(1.0, 0.0, 0.0, 1.0); 4]);
        }
        if self.selected.get() {
            let accent = widget.color();
            let edge = gsk::RoundedRect::from_rect(frame, 0.0);
            snapshot.append_border(&edge, &[BORDER; 4], &[accent; 4]);
        }
    }
}

/// A rectangle of `f64`s as GTK's.
fn rectangle(x: f64, y: f64, width: f64, height: f64) -> graphene::Rect {
    graphene::Rect::new(narrowed(x), narrowed(y), narrowed(width), narrowed(height))
}

/// `value` as the single precision GTK draws with.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a length on the screen is far within single precision"
)]
fn narrowed(value: f64) -> f32 {
    value as f32
}

/// `value` rounded to a whole pixel.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a size on the screen is far within 32 bits"
)]
fn rounded(value: f64) -> i32 {
    value.round() as i32
}
